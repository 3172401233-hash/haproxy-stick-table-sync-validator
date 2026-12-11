from __future__ import annotations

import sys
from collections import OrderedDict, deque
from dataclasses import dataclass, field, fields, is_dataclass
from typing import Any, Callable, Generic, Iterator, Optional, TypeVar

K = TypeVar("K")
V = TypeVar("V")


def estimate_bytes(value: Any, seen: Optional[set[int]] = None) -> int:
    if seen is None:
        seen = set()
    value_id = id(value)
    if value_id in seen:
        return 0
    seen.add(value_id)

    if is_dataclass(value) and not isinstance(value, type):
        total = sys.getsizeof(value)
        for item in fields(value):
            try:
                total += estimate_bytes(getattr(value, item.name), seen)
            except Exception:
                total += sys.getsizeof(None)
        return total
    if isinstance(value, (str, bytes, bytearray)):
        return sys.getsizeof(value)
    if isinstance(value, dict):
        total = sys.getsizeof(value)
        for key, item in value.items():
            total += estimate_bytes(key, seen) + estimate_bytes(item, seen)
        return total
    if isinstance(value, (list, tuple, set, frozenset, deque)):
        total = sys.getsizeof(value)
        for item in value:
            total += estimate_bytes(item, seen)
        return total
    return sys.getsizeof(value)


class CapacityExceeded(RuntimeError):
    def __init__(self, store: str, limit: int | None, current: int, requested: int) -> None:
        self.store = store
        self.limit = limit
        self.current = current
        self.requested = requested
        super().__init__(
            f"{store} capacity exceeded: current={current} requested={requested} limit={limit}"
        )


@dataclass(frozen=True)
class MemoryLimits:
    stick_entries: int = 200_000
    stick_entry_bytes: int = 64 * 1024 * 1024
    sync_batches: int = 20_000
    sync_batch_bytes: int = 32 * 1024 * 1024
    waiting_connections: int = 20_000
    waiting_connection_bytes: int = 16 * 1024 * 1024
    server_map: int = 4_096
    server_map_bytes: int = 4 * 1024 * 1024
    table_snapshots: int = 64
    table_snapshot_bytes: int = 64 * 1024 * 1024
    tombstones: int = 200_000
    tombstone_bytes: int = 32 * 1024 * 1024
    address_leases: int = 100_000
    address_lease_bytes: int = 8 * 1024 * 1024
    client_identities: int = 100_000
    client_identity_bytes: int = 8 * 1024 * 1024
    decision_ring: int = 20_000
    finding_ring: int = 10_000

    def validate(self) -> None:
        for name, value in vars(self).items():
            if isinstance(value, int) and value <= 0:
                raise ValueError(f"memory limit {name} must be positive")

    def named_stores(self) -> dict[str, tuple[int, int | None]]:
        return {
            "stick_entries": (self.stick_entries, self.stick_entry_bytes),
            "sync_batches": (self.sync_batches, self.sync_batch_bytes),
            "waiting_connections": (
                self.waiting_connections,
                self.waiting_connection_bytes,
            ),
            "server_map": (self.server_map, self.server_map_bytes),
            "table_snapshots": (self.table_snapshots, self.table_snapshot_bytes),
        }


class BoundedMap(Generic[K, V]):
    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: Optional[int] = None,
        entry_size: Optional[Callable[[K, V], int]] = None,
        evict_on_full: bool = False,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.entry_size = entry_size or (lambda key, value: estimate_bytes((key, value)))
        self.evict_on_full = evict_on_full
        self._data: OrderedDict[K, V] = OrderedDict()
        self._entry_bytes: dict[K, int] = {}
        self._bytes = 0
        self.insert_rejections = 0
        self.evictions = 0
        self.peak_entries = 0
        self.peak_bytes = 0

    def _size(self, key: K, value: V) -> int:
        try:
            return max(0, int(self.entry_size(key, value)))
        except Exception:
            return estimate_bytes((key, value))

    def put(self, key: K, value: V) -> None:
        new_size = self._size(key, value)
        if key in self._data:
            old_size = self._entry_bytes[key]
            candidate_bytes = self._bytes - old_size + new_size
            if self.max_bytes is not None and candidate_bytes > self.max_bytes:
                self.insert_rejections += 1
                raise CapacityExceeded(
                    self.name, self.max_bytes, self._bytes, new_size
                )
            self._data[key] = value
            self._data.move_to_end(key)
            self._entry_bytes[key] = new_size
            self._bytes = candidate_bytes
            self._update_peaks()
            return

        candidate_bytes = self._bytes + new_size
        if self.max_bytes is not None and candidate_bytes > self.max_bytes:
            if not self.evict_on_full:
                self.insert_rejections += 1
                raise CapacityExceeded(
                    self.name, self.max_bytes, self._bytes, new_size
                )
            while self._data and self._bytes + new_size > self.max_bytes:
                self._evict_oldest()

        if len(self._data) >= self.max_entries:
            if not self.evict_on_full:
                self.insert_rejections += 1
                raise CapacityExceeded(
                    self.name, self.max_entries, len(self._data), 1
                )
            while len(self._data) >= self.max_entries:
                self._evict_oldest()

        self._data[key] = value
        self._data.move_to_end(key)
        self._entry_bytes[key] = new_size
        self._bytes += new_size
        self._update_peaks()

    def __setitem__(self, key: K, value: V) -> None:
        self.put(key, value)

    def get(self, key: K, default: Optional[V] = None) -> Optional[V]:
        return self._data.get(key, default)

    def __getitem__(self, key: K) -> V:
        return self._data[key]

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def __iter__(self) -> Iterator[K]:
        return iter(self._data)

    def keys(self):
        return self._data.keys()

    def values(self):
        return self._data.values()

    def items(self):
        return self._data.items()

    def delete(self, key: K) -> bool:
        if key not in self._data:
            return False
        self._data.pop(key)
        self._bytes -= self._entry_bytes.pop(key)
        return True

    def pop(self, key: K, default: Any = None) -> Any:
        if key not in self._data:
            return default
        value = self._data.pop(key)
        self._bytes -= self._entry_bytes.pop(key)
        return value

    def clear(self) -> None:
        self._data.clear()
        self._entry_bytes.clear()
        self._bytes = 0

    def oldest_key(self) -> Optional[K]:
        return next(iter(self._data), None)

    def _evict_oldest(self) -> None:
        key, _value = self._data.popitem(last=False)
        self._bytes -= self._entry_bytes.pop(key)
        self.evictions += 1

    def _update_peaks(self) -> None:
        self.peak_entries = max(self.peak_entries, len(self._data))
        self.peak_bytes = max(self.peak_bytes, self._bytes)

    def memory_bytes(self) -> int:
        return max(0, self._bytes)

    def usage(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self._data),
            "max_entries": self.max_entries,
            "estimated_bytes": self.memory_bytes(),
            "max_bytes": self.max_bytes,
            "insert_rejections": self.insert_rejections,
            "evictions": self.evictions,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
        }


class BoundedQueue(Generic[V]):
    def __init__(self, name: str, max_items: int, max_bytes: Optional[int] = None) -> None:
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._items: deque[V] = deque()
        self._bytes = 0
        self.rejected = 0

    def enqueue(self, item: V) -> None:
        size = estimate_bytes(item)
        if len(self._items) >= self.max_items or (
            self.max_bytes is not None and self._bytes + size > self.max_bytes
        ):
            self.rejected += 1
            raise CapacityExceeded(self.name, self.max_items, len(self._items), 1)
        self._items.append(item)
        self._bytes += size

    def dequeue(self) -> Optional[V]:
        if not self._items:
            return None
        item = self._items.popleft()
        self._bytes -= estimate_bytes(item)
        return item

    def __len__(self) -> int:
        return len(self._items)

    def usage(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self._items),
            "max_entries": self.max_items,
            "estimated_bytes": self._bytes,
            "max_bytes": self.max_bytes,
            "insert_rejections": self.rejected,
            "evictions": 0,
        }
