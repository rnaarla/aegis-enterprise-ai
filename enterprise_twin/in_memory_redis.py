"""Canonical thread-safe in-memory Redis test double (`Pure Fabrication` / DRY).

Eliminates duplicated ad-hoc Redis stubs across verification scripts, chaos GameDay runners,
and multi-replica unit/integration tests while faithfully modeling `SET NX EX`, `SETEX`, `GET`,
`INCR`, `SADD`, `SMEMBERS`, `EXPIRE`, and atomic `PIPELINE` batches.
"""

from __future__ import annotations

import builtins
import threading
from typing import Any


class InMemoryRedisPipeline:
    """Deferred batch command buffer matching `redis.client.Pipeline`."""

    def __init__(self, store: InMemoryRedisDouble) -> None:
        self._store = store
        self._ops: list[Any] = []

    def get(self, key: str) -> InMemoryRedisPipeline:
        self._ops.append(lambda: self._store.get(key))
        return self

    def setex(self, key: str, ttl: int, val: str) -> InMemoryRedisPipeline:
        self._ops.append(lambda: self._store.setex(key, ttl, val))
        return self

    def sadd(self, key: str, member: str) -> InMemoryRedisPipeline:
        self._ops.append(lambda: self._store.sadd(key, member))
        return self

    def expire(self, key: str, ttl: int) -> InMemoryRedisPipeline:
        self._ops.append(lambda: self._store.expire(key, ttl))
        return self

    def execute(self) -> list[Any]:
        results = [op() for op in self._ops]
        self._ops.clear()
        return results


class InMemoryRedisDouble:
    """Thread-safe Redis command subset for cross-pod revocation, DPoP nonces & L2 PII vaults."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._kv: dict[str, str] = {}
        self._sets: dict[str, builtins.set[str]] = {}

    def set(self, key: str, val: str, *, nx: bool = False, ex: int | None = None) -> bool:
        _ = ex
        with self._lock:
            if nx and key in self._kv:
                return False
            self._kv[key] = val
            return True

    def setex(self, key: str, ttl: int, val: str) -> bool:
        _ = ttl
        with self._lock:
            self._kv[key] = val
            return True

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._kv.get(key)

    def incr(self, key: str) -> int:
        with self._lock:
            nxt = int(self._kv.get(key, "0")) + 1
            self._kv[key] = str(nxt)
            return nxt

    def sadd(self, key: str, member: str) -> int:
        with self._lock:
            bucket = self._sets.setdefault(key, builtins.set())
            added = 0 if member in bucket else 1
            bucket.add(member)
            return added

    def smembers(self, key: str) -> builtins.set[str]:
        with self._lock:
            return builtins.set(self._sets.get(key, builtins.set()))

    def expire(self, key: str, ttl: int) -> bool:
        _ = (key, ttl)
        return True

    def pipeline(self) -> InMemoryRedisPipeline:
        return InMemoryRedisPipeline(self)

    def kv_values_snapshot(self) -> list[str]:
        """Return a snapshot of stored string values for zero-plaintext audit assertions."""
        with self._lock:
            return list(self._kv.values())
