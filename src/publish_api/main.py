"""HTTP API (FastAPI).

Security structure:
- Every route except /healthz is on the `protected` router, whose dependency validates the
  bearer token. A new route added there cannot forget authentication, and a test walks all
  registered routes to prove it (tests/test_api.py).
- Each route then calls `permission(...)`, which applies the deny-by-default policy.

Run locally:  uvicorn --factory publish_api.main:create_app
"""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from publish_api import publisher
from publish_api.auth import (
    AuthError,
    JWKSCache,
    KeyFetcher,
    Principal,
    TokenValidator,
    key_fetcher_for,
)
from publish_api.authz import Action, Policy, authorize
from publish_api.settings import Settings
from publish_api.storage import ObjectStore, store_from_setting
from publish_api.validation import BUNDLE_NAME, MAX_FILES, VERSION_ID, validate_bundle

log = logging.getLogger("publish_api")
audit = logging.getLogger("publish_api.audit")

BundleName = Annotated[str, Path(pattern=BUNDLE_NAME.pattern, description="Bundle name")]
bearer_scheme = HTTPBearer(auto_error=False)


class PublishRequest(BaseModel):
    version: str = Field(pattern=VERSION_ID.pattern, description="Usually the git commit SHA.")
    files: dict[str, str] = Field(
        min_length=1, max_length=MAX_FILES, description="File name -> file content."
    )


class RollbackRequest(BaseModel):
    version: str = Field(pattern=VERSION_ID.pattern)


# ---------- security dependencies ----------


async def require_principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> Principal:
    """401 unless the request carries a valid bearer token."""
    challenge = {"WWW-Authenticate": "Bearer"}
    if credentials is None:
        audit.info(json.dumps({"event": "authentication", "ok": False, "reason": "no token"}))
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token", challenge)
    validator: TokenValidator = request.app.state.validator
    try:
        principal = await validator.validate(credentials.credentials)
    except AuthError as exc:
        # The precise reason is logged for us, not returned to a possible attacker.
        audit.info(json.dumps({"event": "authentication", "ok": False, "reason": str(exc)}))
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid token",
            {"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from None
    return principal


def permission(action: Action) -> Callable[..., Awaitable[Principal]]:
    """403 unless the policy explicitly allows `action` on the bundle in the URL."""

    async def check(
        request: Request,
        bundle: BundleName,
        principal: Annotated[Principal, Depends(require_principal)],
    ) -> Principal:
        decision = authorize(request.app.state.policy, principal, bundle, action)
        if not decision.allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Not allowed to {action} {bundle}")
        return principal

    return check


# ---------- application ----------


def configure_logging() -> None:
    """Send our logs (audit decisions included) to stdout, one message per line.

    On Cloud Run, stdout goes straight to Cloud Logging; nothing else to set up.
    Done once: calling create_app several times does not duplicate the handler.
    """
    if log.handlers:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    log.addHandler(handler)
    log.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def create_app(
    settings: Settings | None = None,
    *,
    store: ObjectStore | None = None,
    policy: Policy | None = None,
    key_fetcher: KeyFetcher | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    configure_logging()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # One shared HTTP client for the whole app (connection reuse), closed on shutdown.
        async with httpx.AsyncClient() as http:
            jwks = JWKSCache(
                key_fetcher or key_fetcher_for(settings.jwks_url, http),
                min_refresh_interval=settings.jwks_min_refresh_seconds,
            )
            # Warm up before serving traffic. If the provider is down we still start:
            # requests are then rejected (fail closed) until keys can be fetched.
            await jwks.refresh()
            app.state.validator = TokenValidator(settings, jwks)
            app.state.store = store or store_from_setting(settings.storage)
            app.state.policy = policy or Policy.from_file(settings.policy_file)
            yield

    app = FastAPI(title="Secure Publish API", version="0.1.0", lifespan=lifespan)

    @app.exception_handler(publisher.PublishError)
    async def publish_error(_: Request, exc: publisher.PublishError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=exc.status_code)

    @app.get("/healthz", tags=["public"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    protected = APIRouter(dependencies=[Depends(require_principal)])

    @protected.get("/bundles/{bundle}")
    async def bundle_status(
        request: Request,
        bundle: BundleName,
        _: Annotated[Principal, Depends(permission("read"))],
    ) -> dict[str, object]:
        store: ObjectStore = request.app.state.store
        return {
            "bundle": bundle,
            "current_version": await publisher.current_version(store, bundle),
            "versions": await publisher.list_versions(store, bundle),
        }

    @protected.post("/bundles/{bundle}/versions", status_code=status.HTTP_201_CREATED)
    async def publish_version(
        request: Request,
        bundle: BundleName,
        body: PublishRequest,
        principal: Annotated[Principal, Depends(permission("publish"))],
    ) -> JSONResponse:
        problems = validate_bundle(body.files)
        if problems:
            return JSONResponse(
                {"detail": "The bundle is not valid; nothing was published.", "errors": problems},
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        result = await publisher.publish(
            request.app.state.store,
            bundle,
            body.version,
            body.files,
            published_by=principal.subject,
        )
        audit.info(
            json.dumps(
                {
                    "event": "publish",
                    "subject": principal.subject,
                    "bundle": bundle,
                    "version": result.version,
                    "previous": result.previous_version,
                    "already_published": result.already_published,
                }
            )
        )
        return JSONResponse(
            {
                "bundle": bundle,
                "version": result.version,
                "previous_version": result.previous_version,
                "files": result.file_count,
                "already_published": result.already_published,
            },
            status_code=status.HTTP_200_OK if result.already_published else status.HTTP_201_CREATED,
        )

    @protected.post("/bundles/{bundle}/rollback")
    async def rollback_version(
        request: Request,
        bundle: BundleName,
        body: RollbackRequest,
        principal: Annotated[Principal, Depends(permission("publish"))],
    ) -> dict[str, object]:
        previous = await publisher.rollback(
            request.app.state.store, bundle, body.version, by=principal.subject
        )
        audit.info(
            json.dumps(
                {
                    "event": "rollback",
                    "subject": principal.subject,
                    "bundle": bundle,
                    "version": body.version,
                    "previous": previous,
                }
            )
        )
        return {"bundle": bundle, "current_version": body.version, "previous_version": previous}

    app.include_router(protected)
    return app
