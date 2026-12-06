"""Local development identity provider: makes a key pair and signs tokens with it.

This plays the role Okta / GitLab / Google play in production, so the API can be run and tried
locally without any account. The private key never leaves the dev/ folder (git-ignored).

    uv run python scripts/dev_tokens.py keys
    uv run python scripts/dev_tokens.py mint --sub alice --groups hr-content-owners
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

DEV = Path("dev")
ISSUER = "https://dev.local/issuer"
AUDIENCE = "publish-api"


def make_keys() -> None:
    DEV.mkdir(exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = f"dev-{uuid.uuid4().hex[:8]}"
    (DEV / "private_key.pem").write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk |= {"kid": kid, "use": "sig", "alg": "RS256"}
    (DEV / "jwks.json").write_text(json.dumps({"keys": [public_jwk]}, indent=2))
    (DEV / "kid.txt").write_text(kid)
    print(f"wrote dev/private_key.pem and dev/jwks.json (kid {kid})")


def mint(subject: str, groups: list[str], minutes: int) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "groups": groups,
        "iat": now,
        "nbf": now,
        "exp": now + minutes * 60,
    }
    key = (DEV / "private_key.pem").read_bytes()
    kid = (DEV / "kid.txt").read_text().strip()
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("keys", help="create a new dev key pair and JWKS")
    m = sub.add_parser("mint", help="print a signed token")
    m.add_argument("--sub", required=True)
    m.add_argument("--groups", default="", help="comma-separated")
    m.add_argument("--minutes", type=int, default=30)
    args = parser.parse_args()
    if args.command == "keys":
        make_keys()
    else:
        print(mint(args.sub, [g for g in args.groups.split(",") if g], args.minutes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
