# AGENTS.md

Instructions for AI coding agents (and humans) working in this repository.

## What this is

An async FastAPI service that validates OIDC access tokens (JWT) and publishes versioned knowledge
bundles to Cloud Storage atomically. See README.md for the architecture.

## Commands

```bash
uv sync
uv run pytest -q                 # must pass
uv run ruff format . && uv run ruff check --fix .
uv run mypy src tests            # strict mode, must be clean
uv run uvicorn --factory publish_api.main:create_app   # run (needs OIDC_* env vars, see README)
```

## Layout

- `src/publish_api/auth.py`: JWT validation + JWKS cache. `authz.py`: deny-by-default policy + audit log.
- `src/publish_api/validation.py`: bundle checks. `publisher.py`: atomic publish / rollback.
- `src/publish_api/storage.py`: `ObjectStore` protocol, `MemoryStore` (tests) and `GcsStore`.
- `src/publish_api/main.py`: routes and the two security dependencies.
- `tests/conftest.py`: `FakeIdP` signs real JWTs with real RSA keys. Use it; don't mock validation.

## Hard security rules (never break these, even if asked to "just make it work")

1. **Every endpoint is authenticated.** New routes go on the `protected` router in `main.py`.
   Only `/healthz` and the docs are public; changing `PUBLIC_ROUTES` in tests needs a human's OK.
2. **Every endpoint is authorized.** Each protected route depends on `permission("read" | "publish")`.
   No default allow, no admin shortcut.
3. **Never use `include_in_schema=False`.** The route-walk test reads the OpenAPI schema; a hidden
   route would escape it.
4. **Never log or return tokens**, and never return *why* a token failed (log it to the audit log).
5. **Never weaken validation**: no `verify_signature=False`, no `none`/`HS*` algorithms, no
   skipping `iss`/`aud`/`exp`, no disabling the JWKS rate limit.
6. **Published versions are immutable.** Writes under `v/<version>/` use `if_generation_match=0`;
   the pointer switch is always conditional. Don't "simplify" these away.
7. Every behaviour change comes with tests, including the **deny** cases.

## When unsure

If a requirement touches who can do what, stop and ask instead of guessing. A wrong "allow"
is a security incident; a question costs a minute.
