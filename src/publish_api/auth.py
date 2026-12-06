"""Authentication: validate an OIDC access token (a JWT) and turn it into a Principal.

Steps, in order:
1. Read the token header WITHOUT trusting it: get `alg` and `kid`.
2. Refuse any algorithm we did not configure (never "none", never HS256 with a public key).
3. Find the public key with that `kid` in the provider's JWKS (cached). Unknown `kid` usually
   means the provider rotated its keys: refresh the JWKS once, rate-limited, then give up.
4. Verify the signature, then the claims: iss, aud, exp, nbf (with a small clock leeway).
5. Read the user's groups. Authorization (what they may do) is a separate step: see authz.py.

Any failure raises AuthError. The reason goes to the logs, never to the caller.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

import httpx
import jwt

from publish_api.settings import Settings

log = logging.getLogger("publish_api.auth")

KeyFetcher = Callable[[], Awaitable[dict[str, Any]]]


class AuthError(Exception):
    """Token rejected. `str(error)` is the reason, for logs only."""


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    groups: frozenset[str]
    issuer: str


def http_key_fetcher(url: str, client: httpx.AsyncClient) -> KeyFetcher:
    async def fetch() -> dict[str, Any]:
        response = await client.get(url, timeout=5.0)  # never wait forever on the provider
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        return data

    return fetch


def file_key_fetcher(path: str) -> KeyFetcher:
    """Local development: read the JWKS from a file made by scripts/dev_tokens.py."""

    async def fetch() -> dict[str, Any]:
        data: dict[str, Any] = json.loads(Path(path).read_text(encoding="utf-8"))
        return data

    return fetch


def key_fetcher_for(url: str, client: httpx.AsyncClient) -> KeyFetcher:
    parsed = urlparse(url)
    if parsed.scheme in ("http", "https"):
        return http_key_fetcher(url, client)
    if parsed.scheme == "file":
        return file_key_fetcher(url2pathname(parsed.netloc + parsed.path))
    return file_key_fetcher(url)  # plain path


class JWKSCache:
    """The identity provider's public keys, cached in memory and refreshed on demand."""

    def __init__(
        self,
        fetch: KeyFetcher,
        *,
        min_refresh_interval: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._min_refresh_interval = min_refresh_interval
        self._clock = clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._last_refresh: float | None = None
        self._lock = asyncio.Lock()
        self.fetch_count = 0

    @property
    def key_ids(self) -> list[str]:
        return sorted(self._keys)

    async def refresh(self) -> bool:
        """Download the keys now. If the provider is down, KEEP the keys we already have:
        tokens signed with them are still valid, so an outage must not log everyone out."""
        self._last_refresh = self._clock()
        self.fetch_count += 1
        try:
            data = await self._fetch()
        except Exception as exc:
            log.warning("JWKS refresh failed, keeping %d cached keys: %s", len(self._keys), exc)
            return False
        keys: dict[str, jwt.PyJWK] = {}
        for item in data.get("keys", []):
            if not isinstance(item, dict) or not item.get("kid") or item.get("use", "sig") != "sig":
                continue
            try:
                keys[item["kid"]] = jwt.PyJWK(item)
            except jwt.PyJWTError as exc:
                log.warning("ignoring unusable key %s: %s", item.get("kid"), exc)
        if not keys:
            log.warning("JWKS contained no usable signing keys; keeping the previous ones")
            return False
        self._keys = keys
        return True

    async def get_key(self, kid: str) -> jwt.PyJWK:
        key = self._keys.get(kid)
        if key is not None:
            return key
        # Unknown kid: maybe the provider rotated its keys. One refresh at a time (no
        # "stampede" of parallel downloads), and at most once per interval, so attackers
        # sending random kids cannot make us hammer the provider.
        async with self._lock:
            key = self._keys.get(kid)
            if key is not None:  # another request refreshed while we were waiting
                return key
            now = self._clock()
            if self._last_refresh is None or now - self._last_refresh >= self._min_refresh_interval:
                await self.refresh()
            key = self._keys.get(kid)
        if key is None:
            raise AuthError(f"unknown signing key id {kid!r}")
        return key


class TokenValidator:
    def __init__(self, settings: Settings, jwks: JWKSCache) -> None:
        self.settings = settings
        self.jwks = jwks

    async def validate(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError(f"malformed token: {exc}") from exc

        alg = header.get("alg")
        if alg not in self.settings.algorithms:
            raise AuthError(f"algorithm {alg!r} is not allowed")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthError("token header has no kid")

        key = await self.jwks.get_key(kid)
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=list(self.settings.algorithms),
                audience=self.settings.audience,
                issuer=self.settings.issuer,
                leeway=self.settings.leeway_seconds,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("token expired") from exc
        except jwt.ImmatureSignatureError as exc:
            raise AuthError("token not valid yet (nbf/iat in the future)") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthError("token is for another audience") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError("token comes from an unexpected issuer") from exc
        except jwt.InvalidSignatureError as exc:
            raise AuthError("bad signature") from exc
        except jwt.PyJWTError as exc:
            raise AuthError(f"invalid token: {exc}") from exc

        raw_groups = claims.get(self.settings.groups_claim, [])
        if not isinstance(raw_groups, list) or not all(isinstance(g, str) for g in raw_groups):
            log.warning(
                "claim %r is not a list of strings; treating as no groups",
                self.settings.groups_claim,
            )
            raw_groups = []
        return Principal(
            subject=str(claims["sub"]), groups=frozenset(raw_groups), issuer=claims["iss"]
        )
