"""Token validation: every way a token can be wrong must be rejected."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Any

import pytest

from publish_api.auth import AuthError, JWKSCache, TokenValidator
from publish_api.settings import ConfigError, Settings
from tests.conftest import FakeIdP, SigningKey, new_key


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_validator(
    idp: FakeIdP, settings: Settings, clock: FakeClock | None = None
) -> TokenValidator:
    jwks = JWKSCache(idp.fetch, min_refresh_interval=60, clock=clock or FakeClock())
    return TokenValidator(settings, jwks)


async def test_valid_token_gives_a_principal(idp: FakeIdP, settings: Settings) -> None:
    validator = make_validator(idp, settings)
    principal = await validator.validate(idp.token(sub="alice", groups=["hr-content-owners"]))
    assert principal.subject == "alice"
    assert principal.groups == frozenset({"hr-content-owners"})


NOW = int(time.time())

BAD_TOKENS: list[tuple[str, Callable[[FakeIdP], str], str]] = [
    ("expired", lambda i: i.token(exp=NOW - 120), "expired"),
    ("not valid yet", lambda i: i.token(nbf=NOW + 600), "not valid yet"),
    ("issued in the future", lambda i: i.token(iat=NOW + 600), "invalid token|not valid yet"),
    ("other issuer", lambda i: i.token(iss="https://evil.example"), "issuer"),
    ("other audience", lambda i: i.token(aud="api://another-app"), "audience"),
    ("no exp", lambda i: i.token(exp=None), "exp"),
    ("no sub", lambda i: i.token(sub=None), "sub"),
    ("no aud", lambda i: i.token(aud=None), "aud"),
    ("unknown kid", lambda i: i.token(key=new_key("rogue")), "unknown signing key"),
    ("alg none", lambda i: i.unsigned_token(), "not allowed"),
    ("HS256 with public key", lambda i: i.hs256_with_public_key(i.keys[0]), "not allowed"),
    ("garbage", lambda i: "not-a-jwt", "malformed"),
    ("empty", lambda i: "", "malformed"),
]


@pytest.mark.parametrize(
    ("case", "make_token", "reason"), BAD_TOKENS, ids=[c[0] for c in BAD_TOKENS]
)
async def test_bad_tokens_are_rejected(
    idp: FakeIdP, settings: Settings, case: str, make_token: Callable[[FakeIdP], str], reason: str
) -> None:
    with pytest.raises(AuthError, match=reason):
        await make_validator(idp, settings).validate(make_token(idp))


async def test_signature_from_another_key_with_a_known_kid_is_rejected(
    idp: FakeIdP, settings: Settings
) -> None:
    impostor = SigningKey("key-1", new_key("x").private_key)  # same kid, different private key
    with pytest.raises(AuthError, match="bad signature"):
        await make_validator(idp, settings).validate(idp.token(key=impostor))


async def test_tampered_payload_is_rejected(idp: FakeIdP, settings: Settings) -> None:
    header, _, signature = idp.token(groups=["readers"]).split(".")
    forged_body = idp.token(groups=["admins"]).split(".")[1]
    with pytest.raises(AuthError):
        await make_validator(idp, settings).validate(f"{header}.{forged_body}.{signature}")


async def test_small_clock_difference_is_tolerated(idp: FakeIdP, settings: Settings) -> None:
    token = idp.token(exp=int(time.time()) - 10)  # expired 10 s ago, leeway is 30 s
    assert (await make_validator(idp, settings).validate(token)).subject == "alice"


@pytest.mark.parametrize("groups", ["admins", [1, 2], {"a": 1}])
async def test_malformed_groups_claim_means_no_groups(
    idp: FakeIdP, settings: Settings, groups: Any
) -> None:
    principal = await make_validator(idp, settings).validate(idp.token(groups=groups))
    assert principal.groups == frozenset()


# ---------- key rotation, caching and outages ----------


async def test_key_rotation_is_picked_up_with_one_refresh(
    idp: FakeIdP, settings: Settings, key2: SigningKey
) -> None:
    clock = FakeClock()
    validator = make_validator(idp, settings, clock)
    await validator.validate(idp.token())
    assert idp.fetches == 1

    idp.keys = [key2]  # the provider rotates its signing key
    clock.now += 3600
    principal = await validator.validate(idp.token(key=key2))
    assert principal.subject == "alice"
    assert idp.fetches == 2


async def test_unknown_kids_cannot_make_us_hammer_the_provider(
    idp: FakeIdP, settings: Settings
) -> None:
    clock = FakeClock()
    validator = make_validator(idp, settings, clock)
    await validator.validate(idp.token())  # first fetch
    for i in range(20):
        with pytest.raises(AuthError):
            await validator.validate(idp.token(key=new_key(f"random-{i}")))
    assert idp.fetches == 1  # within the 60 s interval: no extra downloads at all


async def test_parallel_requests_trigger_a_single_refresh(
    idp: FakeIdP, settings: Settings, key2: SigningKey
) -> None:
    idp.keys = [key2]
    validator = make_validator(idp, settings)
    tokens = [idp.token(key=key2, sub=f"user-{i}") for i in range(25)]
    results = await asyncio.gather(*(validator.validate(t) for t in tokens))
    assert len(results) == 25
    assert idp.fetches == 1  # no "stampede"


async def test_provider_outage_keeps_the_cached_keys(idp: FakeIdP, settings: Settings) -> None:
    clock = FakeClock()
    validator = make_validator(idp, settings, clock)
    await validator.validate(idp.token())
    idp.down = True
    clock.now += 3600
    with pytest.raises(AuthError):  # forces a (failing) refresh
        await validator.validate(idp.token(key=new_key("new")))
    assert (await validator.validate(idp.token())).subject == "alice"  # old key still works


async def test_no_keys_at_all_fails_closed(idp: FakeIdP, settings: Settings) -> None:
    idp.down = True
    with pytest.raises(AuthError, match="unknown signing key"):
        await make_validator(idp, settings).validate(idp.token())


# ---------- dangerous configuration is refused ----------


@pytest.mark.parametrize(
    "overrides",
    [
        {"algorithms": ("none",)},
        {"algorithms": ("RS256", "HS256")},
        {"jwks_url": "http://idp.example.com/keys"},
    ],
)
def test_unsafe_settings_are_refused(overrides: dict[str, Any]) -> None:
    base: dict[str, Any] = {"issuer": "i", "audience": "a", "jwks_url": "https://idp/keys"}
    with pytest.raises(ConfigError):
        Settings(**(base | overrides))
