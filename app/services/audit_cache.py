"""In-memory TTL cache for identical audit URLs."""
from __future__ import annotations

import time
from typing import Any

from app.audit.fetcher import Fetcher


class AuditCache:
    def __init__(self, ttl_seconds: int = 600) -> None:
        self.ttl_seconds = max(0, ttl_seconds)
        self._entries: dict[str, tuple[float, dict[str, Any]]] = {}

    @staticmethod
    def key(url: str) -> str:
        return Fetcher.normalize(url)

    def get(self, url: str) -> dict[str, Any] | None:
        cached = self._entries.get(self.key(url))
        if cached is None:
            return None
        stored_at, result = cached
        if time.monotonic() - stored_at > self.ttl_seconds:
            self._entries.pop(self.key(url), None)
            return None
        return result

    def put(self, url: str, result: dict[str, Any]) -> None:
        self._entries[self.key(url)] = (time.monotonic(), result)

    def clear(self) -> None:
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)
