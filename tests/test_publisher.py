"""Atomic publishing, idempotency, conflicts and rollback, against the in-memory store
(which applies the same conditional-write rules as Cloud Storage)."""

from __future__ import annotations

import json

import pytest

from publish_api import publisher
from publish_api.storage import MemoryStore, PreconditionFailed
from tests.conftest import doc, valid_bundle


async def test_publish_writes_files_then_manifest_then_pointer(store: MemoryStore) -> None:
    result = await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    assert (result.previous_version, result.already_published) == (None, False)
    # Order is what makes it atomic for readers: the pointer moves only at the very end.
    assert store.write_log[-2:] == ["hr/v/v1/manifest.json", "hr/current.json"]
    assert set(store.write_log[:-2]) == {f"hr/v/v1/{name}" for name in valid_bundle()}
    assert await publisher.current_version(store, "hr") == "v1"


async def test_readers_keep_seeing_the_old_version_during_a_publish() -> None:
    seen: list[str | None] = []

    class WatchingStore(MemoryStore):
        async def write(
            self, name: str, data: bytes, *, if_generation_match: int | None = None
        ) -> int:
            if name.startswith("hr/v/v2/"):  # in the middle of uploading v2...
                seen.append(await publisher.current_version(self, "hr"))  # ...what do readers see?
            return await super().write(name, data, if_generation_match=if_generation_match)

    store = WatchingStore()
    await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    await publisher.publish(store, "hr", "v2", valid_bundle(), published_by="ci")
    assert seen and set(seen) == {"v1"}
    assert await publisher.current_version(store, "hr") == "v2"


async def test_republishing_the_same_version_is_a_no_op(store: MemoryStore) -> None:
    await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    writes = len(store.write_log)
    again = await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci-retry")
    assert again.already_published
    assert store.write_log[writes:] == ["hr/current.json"]  # no file re-uploaded


async def test_same_version_with_other_content_is_a_conflict(store: MemoryStore) -> None:
    await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    changed = valid_bundle() | {"parental-leave.md": doc("Changed!")}
    with pytest.raises(publisher.VersionConflict):
        await publisher.publish(store, "hr", "v1", changed, published_by="ci")
    assert await publisher.current_version(store, "hr") == "v1"


async def test_interrupted_publish_can_be_retried(store: MemoryStore) -> None:
    # A previous attempt crashed after uploading one file (no manifest, pointer untouched).
    await store.write("hr/v/v1/parental-leave.md", valid_bundle()["parental-leave.md"].encode())
    result = await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    assert not result.already_published
    assert await publisher.current_version(store, "hr") == "v1"


async def test_concurrent_publish_is_detected_not_overwritten() -> None:
    class RacingStore(MemoryStore):
        """Another publisher moves the pointer between our read and our write."""

        raced = False

        async def write(
            self, name: str, data: bytes, *, if_generation_match: int | None = None
        ) -> int:
            if name == "hr/current.json" and not self.raced:
                self.raced = True
                await super().write(name, json.dumps({"version": "other"}).encode())
            return await super().write(name, data, if_generation_match=if_generation_match)

    store = RacingStore()
    with pytest.raises(publisher.ConcurrentUpdate):
        await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    assert await publisher.current_version(store, "hr") == "other"  # their change is kept


async def test_rollback_switches_the_pointer_back(store: MemoryStore) -> None:
    await publisher.publish(store, "hr", "v1", valid_bundle(), published_by="ci")
    await publisher.publish(store, "hr", "v2", valid_bundle(), published_by="ci")
    writes = len(store.write_log)
    previous = await publisher.rollback(store, "hr", "v1", by="alice")
    assert previous == "v2"
    assert await publisher.current_version(store, "hr") == "v1"
    assert store.write_log[writes:] == ["hr/current.json"]  # instant: one small write
    assert await publisher.list_versions(store, "hr") == ["v1", "v2"]


async def test_rollback_to_an_unknown_version_fails(store: MemoryStore) -> None:
    with pytest.raises(publisher.VersionNotFound):
        await publisher.rollback(store, "hr", "nope", by="alice")


async def test_memory_store_follows_cloud_storage_rules(store: MemoryStore) -> None:
    gen = await store.write("a", b"1", if_generation_match=0)
    with pytest.raises(PreconditionFailed):
        await store.write("a", b"2", if_generation_match=0)  # create-only on existing object
    with pytest.raises(PreconditionFailed):
        await store.write("a", b"2", if_generation_match=gen + 99)  # stale generation
    await store.write("a", b"2", if_generation_match=gen)
    stored = await store.read("a")
    assert stored is not None and stored.data == b"2"
