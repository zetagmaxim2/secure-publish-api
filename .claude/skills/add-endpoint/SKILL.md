---
name: add-endpoint
description: Add or change an HTTP endpoint in the Secure Publish API without weakening authentication, authorization or auditing. Use whenever a task adds a route, changes a route's path or method, or changes who may call it.
---

# Adding an endpoint safely

## 1. Clarify who may call it

Before writing code, write down: which action it needs (`read` or `publish`, or a new action),
and which bundles it applies to. If the request doesn't say, **ask**. Don't pick a default.

## 2. Put it on the protected router

In `src/publish_api/main.py`, inside `create_app`:

```python
@protected.get("/bundles/{bundle}/something")
async def something(
    request: Request,
    bundle: BundleName,
    principal: Annotated[Principal, Depends(permission("read"))],
) -> dict[str, str]:
    ...
```

- `protected` already validates the token; `permission(...)` applies the policy and writes the
  audit log line. Use both, always.
- Path parameters use the validated types (`BundleName`), bodies use Pydantic models with
  patterns/limits (see `PublishRequest`).
- Never set `include_in_schema=False`.
- A new action (beyond read/publish) means updating `Action`, `BundleRules`, the policy file
  format and `policy.example.yaml`. Deny unless explicitly listed.

## 3. Tests (in `tests/test_api.py`)

The route-walk tests cover the new route automatically (401 without token, 401 with a bad token,
403 without rights). Check they still pass, then add:

- the happy path with the right group;
- a user with a *different* bundle's rights is denied;
- bad input gives `422`/`400` with a useful message.

## 4. Verify

```bash
uv run pytest -q
uv run ruff check . && uv run mypy src tests
```

Then update the endpoint table in README.md.
