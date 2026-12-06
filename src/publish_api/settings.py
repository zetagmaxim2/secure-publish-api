"""Configuration, read from environment variables (12-factor style, as on Cloud Run).

The same code works with any OIDC provider; only these values change. Examples:

    Okta:       OIDC_ISSUER=https://<org>.okta.com/oauth2/<server-id>
                OIDC_JWKS_URL=https://<org>.okta.com/oauth2/<server-id>/v1/keys
    GitLab CI:  OIDC_ISSUER=https://gitlab.example.com
                OIDC_JWKS_URL=https://gitlab.example.com/oauth/discovery/keys
    Google:     OIDC_ISSUER=https://accounts.google.com
                OIDC_JWKS_URL=https://www.googleapis.com/oauth2/v3/certs
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Settings:
    issuer: str
    audience: str
    jwks_url: str
    algorithms: tuple[str, ...] = ("RS256",)
    groups_claim: str = "groups"
    leeway_seconds: int = 30
    jwks_min_refresh_seconds: float = 60.0
    storage: str = "memory"  # "memory" (local dev, tests) or "gs://<bucket>"
    policy_file: str = "policy.yaml"

    def __post_init__(self) -> None:
        url = urlparse(self.jwks_url)
        if url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1"):
            raise ConfigError("OIDC_JWKS_URL must use https (http is only allowed for localhost)")
        if any(alg.lower() == "none" or alg.startswith("HS") for alg in self.algorithms):
            # "none" = no signature. HS* = shared secret, which an identity provider never gives us.
            raise ConfigError("only asymmetric algorithms such as RS256 or ES256 are allowed")

    @classmethod
    def from_env(cls) -> Settings:
        def required(name: str) -> str:
            value = os.environ.get(name, "").strip()
            if not value:
                raise ConfigError(f"environment variable {name} is required")
            return value

        return cls(
            issuer=required("OIDC_ISSUER"),
            audience=required("OIDC_AUDIENCE"),
            jwks_url=required("OIDC_JWKS_URL"),
            algorithms=tuple(os.environ.get("OIDC_ALGORITHMS", "RS256").split(",")),
            groups_claim=os.environ.get("OIDC_GROUPS_CLAIM", "groups"),
            leeway_seconds=int(os.environ.get("OIDC_LEEWAY_SECONDS", "30")),
            jwks_min_refresh_seconds=float(os.environ.get("JWKS_MIN_REFRESH_SECONDS", "60")),
            storage=os.environ.get("STORAGE", "memory"),
            policy_file=os.environ.get("POLICY_FILE", "policy.yaml"),
        )
