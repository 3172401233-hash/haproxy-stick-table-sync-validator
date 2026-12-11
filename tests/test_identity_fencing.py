import unittest

from haproxy_stick_table_sync_validator.engine import SafeStickCluster
from haproxy_stick_table_sync_validator.models import (
    HealthRecord,
    HealthState,
    KeyType,
    Request,
    RejectCode,
    StickEntry,
    SyncBatch,
)


def make_request(key: str, client_id: str, at: int, *, epoch: int = 1, node: str = "n1") -> Request:
    return Request(
        request_id=f"req-{key}-{at}",
        at=at,
        node_id=node,
        table_id="stick",
        key=key,
        client_id=client_id,
        source_ip="203.0.113.10",
        address_epoch=epoch,
        key_type=KeyType.SRC_IP.value,
    )


class IdentityFencingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = SafeStickCluster()
        self.engine.add_node("n1", "site-a")
        self.engine.add_table("n1", "stick", KeyType.SRC_IP.value, epoch=100)
        self.engine.register_server(
            at=0, backend_id="payments", server_id="s1", generation=1,
            address="10.0.0.1:8080", site_id="site-a", health=HealthState.UP,
        )
        self.engine.allocate_address("203.0.113.10", "old-user", 0, 1)

    def test_source_address_reuse_does_not_inherit_old_identity(self) -> None:
        self.engine.seed_entry(
            at=0, node_id="n1", table_id="stick", key="203.0.113.10",
            client_id="old-user", source_address="203.0.113.10", address_epoch=1,
            backend_id="payments", server_id="s1", server_generation=1,
            table_epoch=100, expires_at=10_000, key_type=KeyType.SRC_IP.value,
        )
        self.engine.reuse_address("203.0.113.10", "new-user", 100)
        decision = self.engine.route_request(make_request("203.0.113.10", "new-user", 100, epoch=2))

        self.assertEqual(decision.status, "MISS_REBIND")
        self.assertEqual(decision.reason_code, RejectCode.ADDRESS_EPOCH)
        self.assertEqual(self.engine.rejection_counts[RejectCode.ADDRESS_EPOCH], 1)
        entry = self.engine.stick_entries[self.engine.store_key("n1", "stick", "203.0.113.10")]
        self.assertEqual(entry.client_identity_id, "new-user")
        self.assertEqual(entry.address_epoch, 2)
        self.assertGreater(entry.incarnation, 1)

    def test_delayed_old_health_cannot_overwrite_reused_server_generation(self) -> None:
        self.engine.register_server(
            at=600, backend_id="payments", server_id="s1", generation=2,
            address="10.0.0.21:8080", site_id="site-a", health=HealthState.UP, health_epoch=1,
        )
        old_health = HealthRecord(
            backend_id="payments", server_id="s1", server_generation=1,
            health=HealthState.DOWN.value, health_epoch=9, observed_at=180, source_node="old-peer",
        )
        batch = SyncBatch(
            batch_id="old-health-test", table_id="__backend_health__", source_node="old-peer",
            sequence=900, created_at=180, kind="HEALTH", table_epoch=1, health_updates=[old_health],
        )
        batch.checksum = batch.compute_checksum()
        result = self.engine.ingest_batch(batch, "n1", 1_300)

        self.assertFalse(result["accepted"])
        self.assertEqual(result["code"], RejectCode.STALE_HEALTH_GENERATION)
        server = self.engine.get_server("payments", "s1")
        self.assertEqual(server.generation, 2)
        self.assertEqual(server.health, HealthState.UP)

    def test_table_reset_rejects_old_epoch_and_deleted_resurrection(self) -> None:
        self.engine.seed_entry(
            at=0, node_id="n1", table_id="stick", key="cookie-key",
            client_id="user", source_address="203.0.113.11", address_epoch=1,
            backend_id="payments", server_id="s1", server_generation=1,
            table_epoch=100, expires_at=10_000, key_type=KeyType.COOKIE.value,
        )
        clear_batch, _ = self.engine.clear_table(
            at=700, node_id="n1", table_id="stick", new_epoch=200,
        )
        old_entry = StickEntry(
            entry_id="old-replay", table_id="stick", key="cookie-key",
            key_type=KeyType.COOKIE.value, client_identity_id="user",
            source_address="203.0.113.11", address_epoch=1, backend_id="payments",
            server_id="s1", server_generation=1, backend_generation=1,
            table_epoch=100, created_at=-1000, expires_at=10_000, incarnation=1, version=1,
            origin_node="old-peer",
        )
        replay = SyncBatch(
            batch_id="old-replay-test", table_id="stick", source_node="old-peer",
            sequence=901, created_at=250, kind="DELTA", table_epoch=100, entries=[old_entry],
        )
        replay.checksum = replay.compute_checksum()
        result = self.engine.ingest_batch(replay, "n1", 1_300)

        self.assertFalse(result["accepted"])
        self.assertIn(result["code"], {RejectCode.DELETED_RESURRECTION, RejectCode.STALE_TABLE_EPOCH})
        self.assertNotIn(self.engine.store_key("n1", "stick", "cookie-key"), self.engine.stick_entries)
        self.assertEqual(self.engine._replica("n1", "stick").epoch, 200)

    def test_lower_incarnation_cas_cannot_replace_new_binding(self) -> None:
        new_entry = StickEntry(
            entry_id="new", table_id="stick", key="k", key_type=KeyType.COOKIE.value,
            client_identity_id="new-user", source_address="203.0.113.12", address_epoch=1,
            backend_id="payments", server_id="s1", server_generation=1, backend_generation=1,
            table_epoch=100, created_at=100, expires_at=10_000, incarnation=2, version=2,
            origin_node="n1",
        )
        self.engine.stick_entries.put(self.engine.store_key("n1", "stick", "k"), new_entry)
        stale_entry = StickEntry(
            entry_id="stale", table_id="stick", key="k", key_type=KeyType.COOKIE.value,
            client_identity_id="old-user", source_address="203.0.113.12", address_epoch=1,
            backend_id="payments", server_id="s1", server_generation=1, backend_generation=1,
            table_epoch=100, created_at=0, expires_at=10_000, incarnation=1, version=1,
            origin_node="old-peer",
        )
        batch = SyncBatch(
            batch_id="cas-stale", table_id="stick", source_node="old-peer",
            sequence=2, created_at=50, kind="DELTA", table_epoch=100, entries=[stale_entry],
        )
        batch.checksum = batch.compute_checksum()
        result = self.engine.ingest_batch(batch, "n1", 200)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["code"], RejectCode.STALE_ENTRY_INCARNATION)
        current = self.engine.stick_entries[self.engine.store_key("n1", "stick", "k")]
        self.assertEqual(current.client_identity_id, "new-user")

    def test_waiting_connection_deadline_is_bounded_and_resolvable(self) -> None:
        request = make_request("wait-key", "wait-user", 0)
        waiting = self.engine.create_waiting(request, 0, timeout_ms=3_000)
        self.assertEqual(len(self.engine.waiting_connections), 1)
        decision = self.engine.resolve_waiting(waiting.connection_id, 100)
        self.assertIn(decision.status, {"HIT", "MISS_REBIND", "REJECTED"})
        self.assertEqual(len(self.engine.waiting_connections), 0)


if __name__ == "__main__":
    unittest.main()
