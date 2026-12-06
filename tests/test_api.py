"""The HTTP API end to end, and the guarantee that no route can skip security."""

from __future__ import annotations

import logging
import re

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.conftest import FakeIdP, valid_bundle

PUBLIC_ROUTES = {"/healthz", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def protected_routes(app: FastAPI) -> list[tuple[str, str]]:
    """Every (method, path) the API exposes, except the public ones.

    Built from the public OpenAPI schema rather than FastAPI's internal route objects:
    internals change between versions (FastAPI 0.165 started nesting included routers,
    which once made this list silently empty). Rule that keeps this complete: no route
    may use include_in_schema=False (see AGENTS.md).
    """
    routes = []
    for path, operations in app.openapi()["paths"].items():
        if path in PUBLIC_ROUTES:
            continue
        concrete = re.sub(r"\{[^}]+\}", "hr-policies", path)  # fill in path parameters
        routes += [(method.upper(), concrete) for method in sorted(operations)]
    return routes


# ---------- no route can skip authentication or authorization ----------


def test_there_are_protected_routes_to_check(app: FastAPI) -> None:
    assert len(protected_routes(app)) >= 3


def test_every_route_requires_a_token(app: FastAPI, client: TestClient) -> None:
    for method, path in protected_routes(app):
        response = client.request(method, path, json={})
        assert response.status_code == 401, f"{method} {path} is reachable without a token!"
        assert response.headers["WWW-Authenticate"].startswith("Bearer")


def test_every_route_rejects_an_invalid_token(app: FastAPI, client: TestClient) -> None:
    for method, path in protected_routes(app):
        response = client.request(method, path, json={}, headers=auth("bad.token.here"))
        assert response.status_code == 401, f"{method} {path} accepted an invalid token!"


def test_valid_token_without_permission_is_denied_everywhere(
    app: FastAPI, client: TestClient, idp: FakeIdP
) -> None:
    token = idp.token(sub="nobody", groups=[])  # valid identity, no rights at all
    body = {"version": "v1", "files": valid_bundle()}
    for method, path in protected_routes(app):
        response = client.request(method, path, json=body, headers=auth(token))
        assert response.status_code == 403, f"{method} {path} allowed a user with no rights!"


def test_health_check_is_public(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}


def test_error_responses_do_not_reveal_why_a_token_failed(
    client: TestClient, idp: FakeIdP, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="publish_api.audit"):
        response = client.get("/bundles/hr-policies", headers=auth(idp.token(aud="other-app")))
    assert response.json() == {"detail": "Invalid token"}  # vague for the caller...
    assert "another audience" in caplog.text  # ...precise in our logs


# ---------- the publish flow ----------


def test_publish_then_republish_then_rollback(client: TestClient, idp: FakeIdP) -> None:
    owner = auth(idp.token(sub="alice", groups=["hr-content-owners"]))
    url = "/bundles/hr-policies"

    first = client.post(
        f"{url}/versions", json={"version": "v1", "files": valid_bundle()}, headers=owner
    )
    assert first.status_code == 201
    assert first.json()["previous_version"] is None

    retry = client.post(
        f"{url}/versions", json={"version": "v1", "files": valid_bundle()}, headers=owner
    )
    assert retry.status_code == 200 and retry.json()["already_published"] is True

    second = client.post(
        f"{url}/versions", json={"version": "v2", "files": valid_bundle()}, headers=owner
    )
    assert second.json()["previous_version"] == "v1"

    reader = auth(idp.token(sub="bob", groups=["all-employees"]))
    assert client.get(url, headers=reader).json() == {
        "bundle": "hr-policies",
        "current_version": "v2",
        "versions": ["v1", "v2"],
    }

    rolled = client.post(f"{url}/rollback", json={"version": "v1"}, headers=owner)
    assert rolled.json() == {
        "bundle": "hr-policies",
        "current_version": "v1",
        "previous_version": "v2",
    }


def test_ci_job_token_from_main_branch_can_publish(client: TestClient, idp: FakeIdP) -> None:
    ci = auth(idp.token(sub="project_path:knowledge/hr:ref_type:branch:ref:main"))
    response = client.post(
        "/bundles/hr-policies/versions",
        json={"version": "abc123", "files": valid_bundle()},
        headers=ci,
    )
    assert response.status_code == 201


def test_invalid_bundle_is_rejected_with_every_problem(client: TestClient, idp: FakeIdP) -> None:
    owner = auth(idp.token(groups=["hr-content-owners"]))
    files = valid_bundle() | {"../escape.md": "no frontmatter"}
    response = client.post(
        "/bundles/hr-policies/versions", json={"version": "v1", "files": files}, headers=owner
    )
    assert response.status_code == 400
    errors = response.json()["errors"]
    assert any("'../escape.md'" in e for e in errors)
    assert any("frontmatter" in e for e in errors)
    status = client.get("/bundles/hr-policies", headers=owner).json()
    assert status["current_version"] is None  # nothing was published


def test_reusing_a_version_id_for_other_content_is_a_conflict(
    client: TestClient, idp: FakeIdP
) -> None:
    owner = auth(idp.token(groups=["hr-content-owners"]))
    url = "/bundles/hr-policies/versions"
    client.post(url, json={"version": "v1", "files": valid_bundle()}, headers=owner)
    changed = valid_bundle() | {"extra-page.md": valid_bundle()["parental-leave.md"]}
    assert (
        client.post(url, json={"version": "v1", "files": changed}, headers=owner).status_code == 409
    )


@pytest.mark.parametrize("version", ["../v1", "v 1", "", "x" * 65])
def test_bad_version_ids_are_rejected(client: TestClient, idp: FakeIdP, version: str) -> None:
    owner = auth(idp.token(groups=["hr-content-owners"]))
    response = client.post(
        "/bundles/hr-policies/versions",
        json={"version": version, "files": valid_bundle()},
        headers=owner,
    )
    assert response.status_code == 422


def test_rollback_to_unknown_version_is_404(client: TestClient, idp: FakeIdP) -> None:
    owner = auth(idp.token(groups=["hr-content-owners"]))
    response = client.post("/bundles/hr-policies/rollback", json={"version": "nope"}, headers=owner)
    assert response.status_code == 404
