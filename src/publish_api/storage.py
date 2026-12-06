"""Object storage with conditional writes, the building block of atomic publishing.

Every stored object has a `generation` number that changes on each write (Cloud Storage
works exactly like this). A conditional write says "write only if the generation is still N":
- if_generation_match=0  -> create only, fail if the object already exists;
- if_generation_match=N  -> replace only if nobody changed it since I read generation N.
If the condition is false, the write fails with PreconditionFailed instead of silently
overwriting someone else's change (a "race condition").
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Protocol


class PreconditionFailed(Exception):
    pass


@dataclass(frozen=True, slots=True)
class StoredObject:
    data: bytes
    generation: int


class ObjectStore(Protocol):
    async def read(self, name: str) -> StoredObject | None: ...

    async def write(
        self, name: str, data: bytes, *, if_generation_match: int | None = None
    ) -> int: ...

    async def list_names(self, prefix: str) -> list[str]: ...


class MemoryStore:
    """In-memory store with the same rules as Cloud Storage. Used by tests and local runs."""

    def __init__(self) -> None:
        self.objects: dict[str, StoredObject] = {}
        self.write_log: list[str] = []  # order of successful writes, for tests
        self._generation = 0

    async def read(self, name: str) -> StoredObject | None:
        return self.objects.get(name)

    async def write(self, name: str, data: bytes, *, if_generation_match: int | None = None) -> int:
        current = self.objects.get(name)
        if if_generation_match is not None:
            actual = current.generation if current else 0
            if actual != if_generation_match:
                raise PreconditionFailed(
                    f"{name}: generation is {actual}, not {if_generation_match}"
                )
        self._generation += 1
        self.objects[name] = StoredObject(data, self._generation)
        self.write_log.append(name)
        return self._generation

    async def list_names(self, prefix: str) -> list[str]:
        return sorted(name for name in self.objects if name.startswith(prefix))


class GcsStore:
    """Cloud Storage. The Google client is synchronous, so each call runs in a worker thread
    (asyncio.to_thread) and never blocks the event loop. Credentials come from the Cloud Run
    service account (Application Default Credentials); no key file."""

    def __init__(self, bucket: str, client: Any | None = None) -> None:
        if client is None:
            from google.cloud import storage  # optional dependency: pip install .[gcs]

            client = storage.Client()
        self._client = client
        self._bucket = client.bucket(bucket)
        self.bucket_name = bucket

    async def read(self, name: str) -> StoredObject | None:
        def _read() -> StoredObject | None:
            from google.api_core.exceptions import NotFound

            blob = self._bucket.blob(name)
            try:
                data = blob.download_as_bytes()
            except NotFound:
                return None
            return StoredObject(data, int(blob.generation))

        return await asyncio.to_thread(_read)

    async def write(self, name: str, data: bytes, *, if_generation_match: int | None = None) -> int:
        def _write() -> int:
            from google.api_core import exceptions

            blob = self._bucket.blob(name)
            try:
                blob.upload_from_string(
                    data,
                    content_type="application/json" if name.endswith(".json") else "text/plain",
                    if_generation_match=if_generation_match,
                )
            except exceptions.PreconditionFailed as exc:
                raise PreconditionFailed(name) from exc
            return int(blob.generation)

        return await asyncio.to_thread(_write)

    async def list_names(self, prefix: str) -> list[str]:
        def _list() -> list[str]:
            return [b.name for b in self._client.list_blobs(self.bucket_name, prefix=prefix)]

        return await asyncio.to_thread(_list)


def store_from_setting(value: str) -> ObjectStore:
    if value == "memory":
        return MemoryStore()
    if value.startswith("gs://"):
        return GcsStore(value.removeprefix("gs://").strip("/"))
    raise ValueError(f"STORAGE must be 'memory' or 'gs://<bucket>', got {value!r}")
