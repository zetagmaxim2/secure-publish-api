"""Validate a bundle before anything is written: one bad file rejects the whole publish,
and every problem is reported at once so the author can fix them all in one go."""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

BUNDLE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
VERSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")  # e.g. a git commit SHA
# Flat file names only: no folders, no "..", no absolute paths, no hidden files.
DOCUMENT_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}\.md$")
MANIFEST = "bundle.yaml"

MAX_FILES = 500
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 10 * 1024 * 1024

_FRONTMATTER = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)


@cache
def _validator(name: str) -> Draft202012Validator:
    schema = json.loads(resources.files("publish_api.schemas").joinpath(name).read_text("utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _schema_problems(file: str, data: Any, schema: str) -> list[str]:
    data = json.loads(json.dumps(data, default=str))  # YAML dates -> strings
    if not isinstance(data, dict):
        return [f"{file}: expected key: value pairs"]
    return [
        f"{file}: {'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
        for e in sorted(_validator(schema).iter_errors(data), key=lambda e: list(e.path))
    ]


def _load_yaml(file: str, text: str, problems: list[str]) -> Any:
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        problems.append(f"{file}: not valid YAML ({exc.__class__.__name__})")
        return None


def validate_bundle(files: dict[str, str]) -> list[str]:
    """Return a list of problems; an empty list means the bundle can be published."""
    problems: list[str] = []
    if len(files) > MAX_FILES:
        return [f"too many files: {len(files)} (maximum {MAX_FILES})"]
    total = sum(len(text.encode("utf-8")) for text in files.values())
    if total > MAX_TOTAL_BYTES:
        return [f"bundle too large: {total} bytes (maximum {MAX_TOTAL_BYTES})"]

    if MANIFEST not in files:
        problems.append(f"{MANIFEST} is missing")
    documents = sorted(name for name in files if name != MANIFEST)
    if not documents:
        problems.append("the bundle has no .md documents")

    for name in documents:
        if not DOCUMENT_NAME.match(name):
            problems.append(
                f"{name!r}: file names must be lower-case words with dashes ending in .md "
                "(no folders or special characters)"
            )
        if len(files[name].encode("utf-8")) > MAX_FILE_BYTES:
            problems.append(f"{name}: file too large (maximum {MAX_FILE_BYTES} bytes)")

    if MANIFEST in files:
        manifest = _load_yaml(MANIFEST, files[MANIFEST], problems)
        if manifest is not None:
            problems += _schema_problems(MANIFEST, manifest, "bundle.schema.json")

    for name in documents:
        if not name.endswith(".md"):
            continue
        match = _FRONTMATTER.match(files[name])
        if not match:
            problems.append(f"{name}: missing YAML frontmatter between '---' lines at the top")
            continue
        meta = _load_yaml(name, match.group(1), problems)
        if meta is None:
            continue
        problems += _schema_problems(name, meta, "concept.schema.json")
        other = meta.get("translation_of") if isinstance(meta, dict) else None
        if other and other not in files:
            problems.append(
                f"{name}: translation_of points to {other!r}, which is not in the bundle"
            )

    return problems
