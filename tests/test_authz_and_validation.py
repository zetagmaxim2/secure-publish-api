from __future__ import annotations

import logging

import pytest

from publish_api.auth import Principal
from publish_api.authz import Action, Policy, authorize
from publish_api.validation import MAX_FILES, validate_bundle
from tests.conftest import doc, valid_bundle

CI_MAIN = "project_path:knowledge/hr:ref_type:branch:ref:main"
CI_FEATURE = "project_path:knowledge/hr:ref_type:branch:ref:feature-x"


def who(subject: str = "alice", *groups: str) -> Principal:
    return Principal(subject=subject, groups=frozenset(groups), issuer="test")


# Table-driven: every row is one allow/deny case. Deny cases matter most.
CASES: list[tuple[str, Principal, str, Action, bool]] = [
    ("owner can publish", who("a", "hr-content-owners"), "hr-policies", "publish", True),
    ("owner can read", who("a", "hr-content-owners"), "hr-policies", "read", True),
    ("employee can read", who("b", "all-employees"), "hr-policies", "read", True),
    ("employee cannot publish", who("b", "all-employees"), "hr-policies", "publish", False),
    ("no groups: nothing", who("c"), "hr-policies", "read", False),
    ("CI main branch publishes", who(CI_MAIN), "hr-policies", "publish", True),
    ("CI feature branch denied", who(CI_FEATURE), "hr-policies", "publish", False),
    ("unknown bundle denied", who("a", "hr-content-owners"), "payroll", "read", False),
    (
        "rights don't leak across bundles",
        who("a", "hr-content-owners"),
        "finance",
        "publish",
        False,
    ),
    ("bundle with no read rule", who("b", "all-employees"), "finance", "read", False),
    ("group name is exact", who("a", "HR-CONTENT-OWNERS"), "hr-policies", "publish", False),
]


@pytest.mark.parametrize(
    ("case", "principal", "bundle", "action", "allowed"), CASES, ids=[c[0] for c in CASES]
)
def test_authorization_table(
    policy: Policy, case: str, principal: Principal, bundle: str, action: Action, allowed: bool
) -> None:
    assert authorize(policy, principal, bundle, action).allowed is allowed


def test_every_decision_is_audited(policy: Policy, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="publish_api.audit"):
        authorize(policy, who("mallory"), "hr-policies", "publish")
    record = caplog.records[-1].getMessage()
    assert '"subject": "mallory"' in record and '"allowed": false' in record


def test_empty_policy_denies_everything() -> None:
    assert not authorize(Policy.from_mapping({}), who("a", "admins"), "x", "read").allowed


# ---------- bundle validation ----------


def test_valid_bundle_has_no_problems() -> None:
    assert validate_bundle(valid_bundle()) == []


@pytest.mark.parametrize(
    "bad_name",
    ["../secret.md", "sub/folder.md", "/etc/passwd.md", "Notes.md", ".hidden.md", "a.txt"],
)
def test_unsafe_file_names_are_rejected(bad_name: str) -> None:
    files = valid_bundle() | {bad_name: doc("Extra")}
    assert any(repr(bad_name) in p for p in validate_bundle(files))


def test_all_problems_are_reported_with_their_file() -> None:
    files = valid_bundle()
    files["parental-leave.md"] = "---\ntitle: X\nlanguage: de\n---\nbody"
    files["bundle.yaml"] = "title: HR\n"
    problems = validate_bundle(files)
    assert any(p.startswith("parental-leave.md") and "'de'" in p for p in problems)
    assert any(p.startswith("parental-leave.md") and "summary" in p for p in problems)
    assert any(p.startswith("bundle.yaml") and "readers" in p for p in problems)


def test_broken_translation_link_is_rejected() -> None:
    files = valid_bundle()
    del files["conge-parental.md"]
    assert any("translation_of" in p for p in validate_bundle(files))


def test_missing_manifest_and_documents() -> None:
    problems = validate_bundle({"bundle.yaml": "title: Only a manifest\n"})
    assert "the bundle has no .md documents" in problems


def test_too_many_files() -> None:
    files = {f"d{i}.md": doc("x") for i in range(MAX_FILES + 1)}
    assert validate_bundle(files)[0].startswith("too many files")
