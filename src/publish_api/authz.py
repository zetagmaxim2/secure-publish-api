"""Authorization: may this principal do this action on this bundle? Deny by default.

Policy file example (policy.example.yaml):

    bundles:
      hr-policies:
        publish:
          groups: [hr-content-owners]
          # A GitLab CI job's `sub` claim names the project AND the branch, so this
          # lets only the main branch of one project publish:
          subjects: ["project_path:knowledge/hr-policies:ref_type:branch:ref:main"]
        read:
          groups: [all-employees]

Rules:
- A bundle that is not in the policy: nobody can do anything with it.
- A missing `publish` or `read` section: nobody has that right.
- Publishers can also read (they need to see what they published).
Every decision, allowed or not, is written to the audit log.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from publish_api.auth import Principal

audit = logging.getLogger("publish_api.audit")

Action = Literal["publish", "read"]


@dataclass(frozen=True, slots=True)
class Rule:
    groups: frozenset[str] = frozenset()
    subjects: frozenset[str] = frozenset()

    def matches(self, principal: Principal) -> bool:
        return principal.subject in self.subjects or bool(principal.groups & self.groups)

    @classmethod
    def from_mapping(cls, data: dict[str, Any] | None) -> Rule:
        data = data or {}
        return cls(
            groups=frozenset(map(str, data.get("groups", []))),
            subjects=frozenset(map(str, data.get("subjects", []))),
        )


@dataclass(frozen=True, slots=True)
class BundleRules:
    publish: Rule = field(default_factory=Rule)
    read: Rule = field(default_factory=Rule)


@dataclass(frozen=True, slots=True)
class Policy:
    bundles: dict[str, BundleRules]

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> Policy:
        return cls(
            bundles={
                name: BundleRules(
                    publish=Rule.from_mapping(rules.get("publish")),
                    read=Rule.from_mapping(rules.get("read")),
                )
                for name, rules in (data.get("bundles") or {}).items()
            }
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        return cls.from_mapping(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str


def authorize(policy: Policy, principal: Principal, bundle: str, action: Action) -> Decision:
    rules = policy.bundles.get(bundle)
    if rules is None:
        decision = Decision(False, "no policy for this bundle")
    elif rules.publish.matches(principal):
        decision = Decision(True, "publisher")
    elif action == "read" and rules.read.matches(principal):
        decision = Decision(True, "reader")
    else:
        decision = Decision(False, f"not allowed to {action}")

    audit.info(
        json.dumps(
            {
                "event": "authorization",
                "subject": principal.subject,
                "issuer": principal.issuer,
                "bundle": bundle,
                "action": action,
                "allowed": decision.allowed,
                "reason": decision.reason,
            }
        )
    )
    return decision
