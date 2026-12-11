import unittest

from haproxy_stick_table_sync_validator.bounded import (
    BoundedMap,
    BoundedQueue,
    CapacityExceeded,
    MemoryLimits,
    estimate_bytes,
)


class BoundedMapTests(unittest.TestCase):
    def test_entry_count_is_hard_limited(self) -> None:
        store = BoundedMap("entries", max_entries=2)
        store.put("a", {"value": 1})
        store.put("b", {"value": 2})
        with self.assertRaises(CapacityExceeded):
            store.put("c", {"value": 3})
        self.assertEqual(len(store), 2)
        self.assertEqual(store.insert_rejections, 1)

    def test_byte_limit_is_enforced(self) -> None:
        store = BoundedMap("bytes", max_entries=100, max_bytes=200)
        with self.assertRaises(CapacityExceeded):
            store.put("large", "x" * 1_000)
        self.assertEqual(len(store), 0)

    def test_lru_eviction_keeps_capacity(self) -> None:
        store = BoundedMap("cache", max_entries=2, evict_on_full=True)
        store.put("a", 1)
        store.put("b", 2)
        self.assertEqual(store["a"], 1)
        store.put("c", 3)
        self.assertNotIn("a", store)
        self.assertIn("b", store)
        self.assertIn("c", store)
        self.assertEqual(len(store), 2)
        self.assertGreaterEqual(store.evictions, 1)

    def test_replacement_accounts_bytes(self) -> None:
        store = BoundedMap("replace", max_entries=10, max_bytes=10_000)
        store.put("k", "short")
        first_bytes = store.memory_bytes()
        store.put("k", "a much longer value that increases accounting")
        self.assertGreater(store.memory_bytes(), first_bytes)
        self.assertEqual(store["k"], "a much longer value that increases accounting")

    def test_queue_has_real_capacity(self) -> None:
        queue = BoundedQueue("waiting", max_items=2, max_bytes=10_000)
        queue.enqueue({"id": 1})
        queue.enqueue({"id": 2})
        with self.assertRaises(CapacityExceeded):
            queue.enqueue({"id": 3})
        self.assertEqual(queue.dequeue(), {"id": 1})
        self.assertEqual(len(queue), 1)

    def test_memory_limits_named_stores(self) -> None:
        limits = MemoryLimits()
        named = limits.named_stores()
        for name in ("stick_entries", "sync_batches", "waiting_connections", "server_map", "table_snapshots"):
            self.assertIn(name, named)
            self.assertGreater(named[name][0], 0)

    def test_estimate_bytes_handles_dataclass_and_cycles(self) -> None:
        class Node:
            def __init__(self) -> None:
                self.self_ref = self

        self.assertGreater(estimate_bytes({"a": [1, 2, 3]}), 0)
        self.assertGreater(estimate_bytes(Node()), 0)


if __name__ == "__main__":
    unittest.main()
