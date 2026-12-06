"""Test identity provider: real RSA keys and real signed JWTs, generated during the test run.
Nothing is mocked inside the validation logic itself."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from publish_api.authz import Policy
from publish_api.main import create_app
from publish_api.settings import Settings
from publish_api.storage import MemoryStore

ISSUER = "https://idp.test/oauth2/default"
AUDIENCE = "api://publish"


@dataclass(frozen=True)
class SigningKey:
    kid: str
    private_key: rsa.RSAPrivateKey

    @property
    def public_jwk(self) -> dict[str, Any]:
        jwk: dict[str, Any] = json.loads(
            jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key.public_key())
        )
        return jwk | {"kid": self.kid, "use": "sig", "alg": "RS256"}

    @property
    def public_pem(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )


def new_key(kid: str) -> SigningKey:
    return SigningKey(kid, rsa.generate_private_key(public_exponent=65537, key_size=2048))


@pytest.fixture(scope="session")
def key1() -> SigningKey:
    return new_key("key-1")


@pytest.fixture(scope="session")
def key2() -> SigningKey:
    return new_key("key-2")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeIdP:
    """Plays Okta/GitLab: publishes a JWKS and signs tokens."""

    def __init__(self, *keys: SigningKey) -> None:
        self.keys = list(keys)
        self.fetches = 0
        self.down = False

    async def fetch(self) -> dict[str, Any]:
        self.fetches += 1
        if self.down:
            raise httpx.ConnectError("identity provider unreachable")
        return {"keys": [k.public_jwk for k in self.keys]}

    def claims(self, **overrides: Any) -> dict[str, Any]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "alice",
            "groups": [],
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        }
        claims.update(overrides)
        return {k: v for k, v in claims.items() if v is not None}  # None = remove the claim

    def token(self, key: SigningKey | None = None, **overrides: Any) -> str:
        key = key or self.keys[0]
        return jwt.encode(
            self.claims(**overrides), key.private_key, algorithm="RS256", headers={"kid": key.kid}
        )

    def unsigned_token(self, **overrides: Any) -> str:
        """alg=none: a token with no signature at all."""
        header = _b64(json.dumps({"alg": "none", "kid": "key-1"}).encode())
        return f"{header}.{_b64(json.dumps(self.claims(**overrides)).encode())}."

    def hs256_with_public_key(self, key: SigningKey, **overrides: Any) -> str:
        """The classic "algorithm confusion" attack: HMAC-sign using the PUBLIC key as secret."""
        header = _b64(json.dumps({"alg": "HS256", "kid": key.kid}).encode())
        body = _b64(json.dumps(self.claims(**overrides)).encode())
        signature = hmac.new(key.public_pem, f"{header}.{body}".encode(), hashlib.sha256).digest()
        return f"{header}.{body}.{_b64(signature)}"


@pytest.fixture
def idp(key1: SigningKey) -> FakeIdP:
    return FakeIdP(key1)


@pytest.fixture
def settings() -> Settings:
    return Settings(issuer=ISSUER, audience=AUDIENCE, jwks_url="https://idp.test/keys")


@pytest.fixture
def policy() -> Policy:
    return Policy.from_mapping(
        {
            "bundles": {
                "hr-policies": {
                    "publish": {
                        "groups": ["hr-content-owners"],
                        "subjects": ["project_path:knowledge/hr:ref_type:branch:ref:main"],
                    },
                    "read": {"groups": ["all-employees"]},
                },
                "finance": {"publish": {"groups": ["finance-owners"]}},
            }
        }
    )


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def app(settings: Settings, store: MemoryStore, policy: Policy, idp: FakeIdP) -> FastAPI:
    return create_app(settings, store=store, policy=policy, key_fetcher=idp.fetch)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:  # "with" runs the startup/shutdown lifespan
        yield test_client


def doc(title: str, language: str = "en", **extra: str) -> str:
    meta = {
        "title": title,
        "summary": "A short summary for the test document.",
        "language": language,
        "owner": "hr-team",
        **extra,
    }
    return "---\n" + "\n".join(f"{k}: {v}" for k, v in meta.items()) + "\n---\n# Body\nText.\n"


def valid_bundle() -> dict[str, str]:
    return {
        "bundle.yaml": "title: HR policies\ndescription: HR rules for every employee.\n"
        "readers: [all-employees]\n",
        "parental-leave.md": doc("Parental leave", translation_of="conge-parental.md"),
        "conge-parental.md": doc("Congé parental", "fr", translation_of="parental-leave.md"),
    }
