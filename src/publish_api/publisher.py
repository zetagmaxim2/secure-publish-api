"""Atomic publishing: readers see the old version or the new one, never a mix.

Layout in the bucket:

    <bundle>/v/<version>/<file>          every file of a version; never overwritten
    <bundle>/v/<version>/manifest.json   written LAST: "this version is complete"
    <bundle>/current.json                tiny pointer {"version": ...}; the only thing that changes

Publishing = upload a complete new version next to the old one, then switch the pointer with a
conditional write. Switching one small object is atomic. Rollback = switch the pointer back.
Readers (the Knowledge MCP Server) read the pointer first, then files under that version.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from publish_api.storage import ObjectStore, PreconditionFailed

MAX_PARALLEL_UPLOADS = 16


class PublishError(Exception):
    status_code = 500


class VersionConflict(PublishError):
    """The version id is already used by different content. Versions are immutable."""

    status_code = 409


class ConcurrentUpdate(PublishError):
    """Someone else changed the pointer at the same moment. Safe to retry."""

    status_code = 409


class VersionNotFound(PublishError):
    status_code = 404


@dataclass(frozen=True, slots=True)
class PublishResult:
    bundle: str
    version: str
    previous_version: str | None
    file_count: int
    already_published: bool


def pointer_name(bundle: str) -> str:
    return f"{bundle}/current.json"


def version_prefix(bundle: str, version: str) -> str:
    return f"{bundle}/v/{version}/"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


async def current_version(store: ObjectStore, bundle: str) -> str | None:
    pointer = await store.read(pointer_name(bundle))
    if pointer is None:
        return None
    version: str = json.loads(pointer.data)["version"]
    return version


async def list_versions(store: ObjectStore, bundle: str) -> list[str]:
    """Complete versions only (those with a manifest), oldest name first."""
    names = await store.list_names(f"{bundle}/v/")
    return sorted(
        name.removeprefix(f"{bundle}/v/").removesuffix("/manifest.json")
        for name in names
        if name.endswith("/manifest.json")
    )


async def _write_immutable(store: ObjectStore, name: str, data: bytes) -> None:
    try:
        await store.write(name, data, if_generation_match=0)  # create only
    except PreconditionFailed:
        # Already there: fine if identical (a retry after an interrupted publish),
        # a conflict if different (versions never change once written).
        existing = await store.read(name)
        if existing is None or existing.data != data:
            raise VersionConflict(f"{name} already exists with different content") from None


async def _switch_pointer(store: ObjectStore, bundle: str, version: str, by: str) -> str | None:
    pointer = await store.read(pointer_name(bundle))
    previous = json.loads(pointer.data)["version"] if pointer else None
    body = {"version": version, "previous": previous, "updated_by": by, "updated_at": _now()}
    try:
        await store.write(
            pointer_name(bundle),
            json.dumps(body).encode(),
            if_generation_match=pointer.generation if pointer else 0,
        )
    except PreconditionFailed:
        raise ConcurrentUpdate(
            f"{bundle}: another publish changed the current version at the same time; retry"
        ) from None
    return previous


async def publish(
    store: ObjectStore,
    bundle: str,
    version: str,
    files: dict[str, str],
    *,
    published_by: str,
    now: Callable[[], str] = _now,
) -> PublishResult:
    """Publish a validated bundle. Idempotent: publishing the same version with the same
    content again is a no-op (CI jobs get retried); different content is a conflict."""
    prefix = version_prefix(bundle, version)
    hashes = {name: _sha256(text) for name, text in sorted(files.items())}

    existing = await store.read(prefix + "manifest.json")
    if existing is not None:
        if json.loads(existing.data)["files"] != hashes:
            raise VersionConflict(f"version {version!r} of {bundle!r} exists with other content")
        already_published = True
    else:
        limit = asyncio.Semaphore(MAX_PARALLEL_UPLOADS)

        async def upload(name: str, text: str) -> None:
            async with limit:
                await _write_immutable(store, prefix + name, text.encode("utf-8"))

        async with asyncio.TaskGroup() as group:  # if one upload fails, the others are cancelled
            for name, text in files.items():
                group.create_task(upload(name, text))

        manifest = {
            "bundle": bundle,
            "version": version,
            "files": hashes,
            "published_by": published_by,
            "published_at": now(),
        }
        await _write_immutable(store, prefix + "manifest.json", json.dumps(manifest).encode())
        already_published = False

    previous = await _switch_pointer(store, bundle, version, published_by)
    return PublishResult(bundle, version, previous, len(files), already_published)


async def rollback(store: ObjectStore, bundle: str, version: str, *, by: str) -> str | None:
    """Point the bundle back at an earlier complete version. Nothing is re-uploaded."""
    if await store.read(version_prefix(bundle, version) + "manifest.json") is None:
        raise VersionNotFound(f"{bundle!r} has no complete version {version!r}")
    return await _switch_pointer(store, bundle, version, by)
