# Secure Publish API

An async **FastAPI** service that publishes versioned bundles of knowledge documents (Markdown +
YAML) to **Google Cloud Storage**, protected by **OAuth 2.0 / OpenID Connect**:

* every request must carry a **JWT access token**, validated against the identity provider's
  public keys (**JWKS**): signature, `kid` rotation, `iss`, `aud`, `exp`, `nbf`;
* every action is checked against a **deny-by-default** policy (groups and subjects per bundle),
  and every decision is written to an **audit log**;
* publishing is **atomic** (readers see the old version or the new one, never a mix),
  **idempotent** (CI can safely retry), and **rollback is instant**.

It's the companion of the *Knowledge MCP Server*, which serves these bundles to AI agents.

## Architecture

```mermaid
sequenceDiagram
    autonumber
    participant C as Publisher (CI job or person)
    participant IdP as OIDC identity provider
    participant API as Secure Publish API
    participant GCS as Cloud Storage

    C->>IdP: sign in / get ID token
    IdP-->>C: signed JWT (RS256)
    C->>API: POST /bundles/hr-policies/versions (Bearer JWT)
    API->>API: validate JWT with cached JWKS (refresh on unknown kid)
    API->>API: authorize(subject, groups, bundle, "publish"): deny by default, audit log
    API->>API: validate every file (names, size, JSON Schema frontmatter, links)
    API->>GCS: write files to hr-policies/v/<version>/ (create-only)
    API->>GCS: write manifest.json last
    API->>GCS: switch hr-policies/current.json (conditional on generation)
    API-->>C: 201 Created (or 200 if this exact version was already published)
```

Bucket layout:

```text
hr-policies/
  current.json                 -> {"version": "a1b2c3d", "published_by": "...", ...}
  v/9f8e7d6/...                   older version, kept for rollback
  v/a1b2c3d/parental-leave.md
  v/a1b2c3d/bundle.yaml
  v/a1b2c3d/manifest.json      <- written last: "this version is complete"
```

## Endpoints

| Method | Path | Permission | Result |
|---|---|---|---|
| GET | `/healthz` | public | `{"status": "ok"}` |
| GET | `/bundles/{bundle}` | `read` | current version + all versions |
| POST | `/bundles/{bundle}/versions` | `publish` | `201` new, `200` already published, `400` invalid bundle (all problems listed), `409` version id reused for other content or concurrent publish |
| POST | `/bundles/{bundle}/rollback` | `publish` | switches the pointer back; `404` unknown version |

`401` = no or invalid token (with a `WWW-Authenticate: Bearer` header), `403` = valid identity but
no permission. Interactive docs at `/docs`.

## Quick start (Windows PowerShell)

Requires [uv](https://docs.astral.sh/uv/) (`winget install astral-sh.uv`).

```powershell
uv sync
uv run pytest                 # 76 tests
```

Run it locally with a **local development identity provider** (a script that creates an RSA key
pair and signs tokens, playing the role of Okta / Entra ID / Google / GitLab):

```powershell
uv run python scripts/dev_tokens.py keys          # writes dev/jwks.json + dev/private_key.pem (git-ignored)

$env:OIDC_ISSUER   = "https://dev.local/issuer"
$env:OIDC_AUDIENCE = "publish-api"
$env:OIDC_JWKS_URL = "dev/jwks.json"
$env:POLICY_FILE   = "policy.example.yaml"
uv run uvicorn --factory publish_api.main:create_app --port 8000
```

In a second terminal:

```powershell
$owner  = uv run python scripts/dev_tokens.py mint --sub alice --groups hr-content-owners
$reader = uv run python scripts/dev_tokens.py mint --sub bob --groups all-employees

# 403: a reader can't publish
uv run python scripts/publish_folder.py ..\knowledge-mcp-server\knowledge\hr-policies --bundle hr-policies --version v1 --token $reader
# 201: the owner can
uv run python scripts/publish_folder.py ..\knowledge-mcp-server\knowledge\hr-policies --bundle hr-policies --version v1 --token $owner
# 200: the reader can read
curl.exe -H "Authorization: Bearer $reader" http://127.0.0.1:8000/bundles/hr-policies
```

The server prints one JSON audit line per decision:

```json
{"event": "authorization", "subject": "bob", "issuer": "https://dev.local/issuer", "bundle": "hr-policies", "action": "publish", "allowed": false, "reason": "not allowed to publish"}
```

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `OIDC_ISSUER` | required | Expected `iss` claim |
| `OIDC_AUDIENCE` | required | Expected `aud` claim (this API's identifier) |
| `OIDC_JWKS_URL` | required | Provider's public keys (https only, except localhost; or a local file for dev) |
| `OIDC_ALGORITHMS` | `RS256` | Allowed signing algorithms. `none` and `HS*` are refused at startup |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim holding the user's groups |
| `OIDC_LEEWAY_SECONDS` | `30` | Tolerated clock difference |
| `JWKS_MIN_REFRESH_SECONDS` | `60` | Minimum time between two JWKS downloads |
| `STORAGE` | `memory` | `memory` (dev) or `gs://<bucket>` |
| `POLICY_FILE` | `policy.yaml` | Who may publish / read each bundle |

The policy (see [`policy.example.yaml`](policy.example.yaml)):

```yaml
bundles:
  hr-policies:
    publish:
      groups: [hr-content-owners]
      subjects: ["project_path:knowledge/hr-policies:ref_type:branch:ref:main"]   # a CI job, main branch only
    read:
      groups: [all-employees]
```

## Security, in detail

**Token validation** (`auth.py`), all covered by tests that use real RSA keys and real signed JWTs:

| Attack / mistake | What happens |
|---|---|
| Expired, not-yet-valid, wrong issuer, wrong audience, missing `exp`/`sub`/`aud` | `401` |
| `alg: none` (no signature) | refused before any decoding |
| **Algorithm confusion**: HS256 signed with the public key as an HMAC secret | refused: only the configured asymmetric algorithms are accepted |
| Signature from another key with a known `kid` | `401` bad signature |
| Payload edited after signing | `401` |
| Malformed `groups` claim (string, numbers, object) | treated as *no groups* (fail closed) |

**Key rotation and outages** (`JWKSCache`):

* keys are cached by `kid`; an unknown `kid` triggers **one** refresh (the provider rotated keys);
* refreshes are **rate-limited** (60 s), so random `kid`s can't make the API hammer the provider;
* 25 simultaneous requests with a new `kid` cause **a single download** (an `asyncio.Lock` stops
  the "thundering herd");
* if the provider is down, the **old keys keep working**; with no keys at all, everything is
  rejected (**fail closed**).

**No route can skip security.** All routes except `/healthz` sit on a router whose dependency
validates the token. A test walks every route of the OpenAPI schema and proves each one returns
`401` without a token, `401` with a bad token and `403` without permission. A new endpoint is
covered automatically.

**Vague to callers, precise in logs.** The caller only gets "Invalid token"; the reason ("token
is for another audience") goes to the audit log. Tokens are never logged.

## Publishing: atomic, idempotent, reversible

* Files go to a new **immutable** prefix with Cloud Storage's `if_generation_match=0` (create-only):
  a published version can never be modified.
* `manifest.json` (file list + SHA-256 hashes) is written **last**: a version without a manifest
  is incomplete and is never pointed to.
* The pointer switch is a **conditional write** on the pointer's generation: if someone published
  in between, we get `409 Conflict` instead of silently overwriting their change (optimistic
  concurrency).
* Same version id + same content = **no-op** (`200`), so CI retries are safe. Same id + different
  content = `409`. A crashed upload can simply be retried.
* **Rollback** = rewrite one small pointer: instant, nothing to copy.
* Uploads run in parallel (`asyncio.TaskGroup`, max 16 at a time). The Cloud Storage client is
  synchronous, so calls run in worker threads (`asyncio.to_thread`) to keep the event loop free.

`MemoryStore` applies the same generation rules as Cloud Storage, so the tests cover the real
concurrency logic, including a race where another publisher moves the pointer mid-publish.

## Deploying to Google Cloud Run

```powershell
gcloud run deploy publish-api --source . --region northamerica-northeast1 `
  --service-account publisher@YOUR-PROJECT.iam.gserviceaccount.com `
  --set-env-vars "STORAGE=gs://YOUR-knowledge-bucket,OIDC_ISSUER=...,OIDC_AUDIENCE=...,OIDC_JWKS_URL=..."
```

The service account needs `roles/storage.objectAdmin` on that one bucket only, while the MCP
server's account only reads it (least privilege, separate identities).

## Working on this repo with AI agents

* [`AGENTS.md`](AGENTS.md): commands and the hard security rules (`CLAUDE.md` imports it).
* [`.claude/settings.json`](.claude/settings.json): hooks run ruff + mypy after every edit and
  the full test suite before the agent may finish; the dev private key is blocked from reads.
* [`.claude/skills/add-endpoint`](.claude/skills/add-endpoint/SKILL.md): the checklist an agent
  follows to add an endpoint without weakening security.

## Limitations and next steps

* Tested against a local test identity provider (real RSA keys and JWTs), not yet wired to a
  hosted provider. Any OIDC provider works by changing the four `OIDC_*` variables.
* `GcsStore` maps Cloud Storage's precondition errors but hasn't been run against a real bucket yet;
  the same rules are enforced by `MemoryStore` in tests.
* Next: OIDC discovery (`/.well-known/openid-configuration`) instead of a configured JWKS URL;
  rate limiting per subject; OpenTelemetry traces; deleting old versions after N days.
