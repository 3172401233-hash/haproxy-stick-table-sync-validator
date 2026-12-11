from __future__ import annotations

from collections import Counter, deque
from dataclasses import replace
from typing import Any, Optional

from .hashing import checksum
from .bounded import BoundedMap, MemoryLimits, estimate_bytes
from .models import (
    Decision,
    DecisionStatus,
    HealthRecord,
    HealthState,
    NodeState,
    Request,
    RejectCode,
    ServerRecord,
    StickEntry,
    SyncBatch,
    TableReplica,
    TableSnapshot,
    Tombstone,
    WaitingConnection,
)


class SafeStickCluster:
    """Reference HAProxy stick-table cluster with generation-fenced sync."""

    def __init__(self, limits: Optional[MemoryLimits] = None, seed: int = 82300) -> None:
        self.limits = limits or MemoryLimits()
        self.limits.validate()
        self.seed = seed
        self.nodes: dict[str, NodeState] = {}
        self.replicas: dict[tuple[str, str], TableReplica] = {}
        self.table_kinds: dict[str, str] = {}

        self.stick_entries = BoundedMap(
            "stick_entries",
            self.limits.stick_entries,
            self.limits.stick_entry_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
        )
        self.sync_batches = BoundedMap(
            "sync_batches",
            self.limits.sync_batches,
            self.limits.sync_batch_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
            evict_on_full=True,
        )
        self.waiting_connections = BoundedMap(
            "waiting_connections",
            self.limits.waiting_connections,
            self.limits.waiting_connection_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
        )
        self.server_map = BoundedMap(
            "server_map",
            self.limits.server_map,
            self.limits.server_map_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
        )
        self.table_snapshots = BoundedMap(
            "table_snapshots",
            self.limits.table_snapshots,
            self.limits.table_snapshot_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
            evict_on_full=True,
        )
        self.tombstones = BoundedMap(
            "stick_tombstones",
            self.limits.tombstones,
            self.limits.tombstone_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
        )
        self.address_leases = BoundedMap(
            "address_leases",
            self.limits.address_leases,
            self.limits.address_lease_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
        )
        self.client_identities = BoundedMap(
            "client_identities",
            self.limits.client_identities,
            self.limits.client_identity_bytes,
            entry_size=lambda key, value: estimate_bytes(key) + estimate_bytes(value),
        )

        self.sequences: Counter[str] = Counter()
        self.batch_serial = 0
        self.counters: Counter[str] = Counter()
        self.rejection_counts: Counter[str] = Counter()
        self.decisions: deque[Decision] = deque(maxlen=self.limits.decision_ring)
        self.findings: deque[dict[str, Any]] = deque(maxlen=self.limits.finding_ring)
        self.tracked_clients: set[str] = set()
        self.client_trace: dict[str, list[dict[str, Any]]] = {}
        self.last_client_server: dict[str, str] = {}
        self.binding_change_counts: Counter[str] = Counter()
        self.rebind_latencies_ms: list[int] = []
        self.convergence_events: list[dict[str, Any]] = []
        self.default_ttl_ms = 30 * 60 * 1000

    @staticmethod
    def store_key(node_id: str, table_id: str, key: str) -> str:
        return f"{node_id}\x1f{table_id}\x1f{key}"

    def add_node(self, node_id: str, site_id: str) -> NodeState:
        if node_id in self.nodes:
            raise ValueError(f"node already exists: {node_id}")
        node = NodeState(node_id=node_id, site_id=site_id)
        self.nodes[node_id] = node
        return node

    def add_table(
        self,
        node_id: str,
        table_id: str,
        key_type: str = "cookie",
        epoch: int = 100,
    ) -> TableReplica:
        if node_id not in self.nodes:
            raise KeyError(f"unknown node: {node_id}")
        replica = TableReplica(
            node_id=node_id,
            table_id=table_id,
            key_type=key_type,
            epoch=epoch,
        )
        self.replicas[(node_id, table_id)] = replica
        self.table_kinds[table_id] = key_type
        return replica

    def set_partition(
        self,
        node_id: str,
        partitioned: bool,
        at: int,
        until: Optional[int] = None,
    ) -> None:
        node = self.nodes[node_id]
        node.partitioned = partitioned
        node.partition_until = until if partitioned else None
        node.state = "PARTITIONED" if partitioned else "ONLINE"
        node.last_heartbeat_at = at
        self.add_finding(
            "NETWORK_PARTITION" if partitioned else "NETWORK_HEALED",
            at,
            node_id,
            {"until": until},
        )

    def register_server(
        self,
        *,
        at: int,
        backend_id: str,
        server_id: str,
        generation: int,
        address: str,
        site_id: str,
        health: HealthState = HealthState.UP,
        health_epoch: int = 1,
        backend_generation: int = 1,
        drain_epoch: int = 0,
    ) -> ServerRecord:
        record = ServerRecord(
            backend_id=backend_id,
            server_id=server_id,
            generation=generation,
            address=address,
            site_id=site_id,
            health=health,
            health_epoch=health_epoch,
            backend_generation=backend_generation,
            drain_epoch=drain_epoch,
            observed_at=at,
        )
        self.server_map.put(record.ref, record)
        return record

    def get_server(self, backend_id: str, server_id: str) -> Optional[ServerRecord]:
        return self.server_map.get(f"{backend_id}/{server_id}")

    def allocate_address(
        self,
        address: str,
        client_id: str,
        at: int,
        epoch: int = 1,
    ) -> Any:
        from .models import AddressLease

        lease = AddressLease(
            address=address,
            owner_client_id=client_id,
            allocation_epoch=epoch,
            allocated_at=at,
        )
        self.address_leases.put(address, lease)
        return lease

    def reuse_address(self, address: str, new_client_id: str, at: int) -> Any:
        from .models import AddressLease

        old = self.address_leases.get(address)
        epoch = old.allocation_epoch + 1 if old else 1
        lease = AddressLease(
            address=address,
            owner_client_id=new_client_id,
            allocation_epoch=epoch,
            allocated_at=at,
            released_at=old.allocated_at if old else None,
            reuse_count=(old.reuse_count + 1 if old else 1),
        )
        self.address_leases.put(address, lease)
        return lease

    def register_client(
        self,
        client_id: str,
        source_address: str,
        address_epoch: int,
        at: int,
        cookie_key: Optional[str] = None,
    ) -> None:
        from .models import ClientIdentity

        self.client_identities.put(
            client_id,
            ClientIdentity(
                client_id=client_id,
                source_address=source_address,
                address_epoch=address_epoch,
                cookie_key=cookie_key,
                created_at=at,
            ),
        )

    def seed_entry(
        self,
        *,
        at: int,
        node_id: str,
        table_id: str,
        key: str,
        client_id: str,
        source_address: str,
        address_epoch: int,
        backend_id: str,
        server_id: str,
        server_generation: int,
        table_epoch: int,
        expires_at: int,
        key_type: Optional[str] = None,
        cookie_key: Optional[str] = None,
        incarnation: int = 1,
        version: int = 1,
        created_at: Optional[int] = None,
    ) -> StickEntry:
        entry = StickEntry(
            entry_id=f"seed-{node_id}-{table_id}-{key}-{incarnation}",
            table_id=table_id,
            key=key,
            key_type=key_type or self.table_kinds.get(table_id, "cookie"),
            client_identity_id=client_id,
            source_address=source_address,
            address_epoch=address_epoch,
            backend_id=backend_id,
            server_id=server_id,
            server_generation=server_generation,
            backend_generation=1,
            table_epoch=table_epoch,
            created_at=at - 1000 if created_at is None else created_at,
            expires_at=expires_at,
            incarnation=incarnation,
            version=version,
            cookie_key=cookie_key,
            origin_node=node_id,
            last_seen_at=at,
            hit_count=1,
        )
        self.stick_entries.put(self.store_key(node_id, table_id, key), entry)
        return entry

    def create_batch(
        self,
        source_node: str,
        table_id: str,
        kind: str,
        *,
        at: int,
        table_epoch: int,
        entries: Optional[list[StickEntry]] = None,
        tombstones: Optional[list[Tombstone]] = None,
        health_updates: Optional[list[HealthRecord]] = None,
        clear_before_ms: Optional[int] = None,
        snapshot_id: Optional[str] = None,
        peer_term: int = 1,
    ) -> SyncBatch:
        self.sequences[source_node] += 1
        self.batch_serial += 1
        batch = SyncBatch(
            batch_id=f"batch-{source_node}-{self.sequences[source_node]}-{self.batch_serial:06d}",
            table_id=table_id,
            source_node=source_node,
            sequence=self.sequences[source_node],
            created_at=at,
            kind=kind,
            table_epoch=table_epoch,
            peer_term=peer_term,
            clear_before_ms=clear_before_ms,
            snapshot_id=snapshot_id,
            entries=list(entries or []),
            tombstones=list(tombstones or []),
            health_updates=list(health_updates or []),
        )
        batch.checksum = batch.compute_checksum()
        self.sync_batches.put(batch.batch_id, batch)
        return batch

    def record_health(
        self,
        *,
        at: int,
        backend_id: str,
        server_id: str,
        health: HealthState,
        health_epoch: Optional[int] = None,
        source_node: str = "control",
        observed_at: Optional[int] = None,
    ) -> SyncBatch:
        current = self.get_server(backend_id, server_id)
        if current is None:
            raise KeyError(f"unknown server {backend_id}/{server_id}")
        if health_epoch is None:
            health_epoch = current.health_epoch + 1 if health != current.health else current.health_epoch
        record = HealthRecord(
            backend_id=backend_id,
            server_id=server_id,
            server_generation=current.generation,
            health=health.value,
            health_epoch=health_epoch,
            observed_at=observed_at if observed_at is not None else at,
            source_node=source_node,
        )
        batch = self.create_batch(
            source_node,
            "__backend_health__",
            "HEALTH",
            at=at,
            table_epoch=1,
            health_updates=[record],
        )
        record.batch_id = batch.batch_id
        batch.checksum = batch.compute_checksum()
        self.sync_batches.put(batch.batch_id, batch)
        result = self.ingest_batch(batch, source_node, at)
        if not result["accepted"]:
            raise RuntimeError(f"local health batch rejected: {result['code']}")
        return batch

    def clear_table(
        self,
        *,
        at: int,
        node_id: str,
        table_id: str,
        new_epoch: int,
        reason: str = "OPERATOR_TABLE_CLEAR",
    ) -> tuple[SyncBatch, int]:
        replica = self._replica(node_id, table_id)
        prefix = f"{node_id}\x1f{table_id}\x1f"
        tombstones: list[Tombstone] = []
        removed = 0
        for store_key in list(self.stick_entries.keys()):
            if not store_key.startswith(prefix):
                continue
            entry = self.stick_entries.get(store_key)
            if entry is None:
                continue
            removed += 1
            tombstones.append(
                Tombstone(
                    table_id=table_id,
                    key=entry.key,
                    incarnation=entry.incarnation,
                    table_epoch=new_epoch,
                    version=entry.version + 1,
                    deleted_at=at,
                    batch_id="",
                    reason=reason,
                    node_id=node_id,
                    client_identity_id=entry.client_identity_id,
                )
            )
        batch = self.create_batch(
            node_id,
            table_id,
            "RESET",
            at=at,
            table_epoch=new_epoch,
            tombstones=tombstones,
            clear_before_ms=at,
        )
        for tombstone in batch.tombstones:
            tombstone.batch_id = batch.batch_id
        batch.checksum = batch.compute_checksum()
        self.sync_batches.put(batch.batch_id, batch)
        result = self.ingest_batch(batch, node_id, at)
        if not result["accepted"]:
            raise RuntimeError(f"clear batch rejected: {result['code']}")
        self.convergence_events.append(
            {"at": at, "event": "local_clear", "node": node_id, "table": table_id, "epoch": new_epoch}
        )
        return batch, removed

    def expire_entries(
        self,
        at: int,
        node_id: Optional[str] = None,
        table_id: Optional[str] = None,
        keys: Optional[set[str]] = None,
    ) -> list[StickEntry]:
        expired: list[StickEntry] = []
        for store_key in list(self.stick_entries.keys()):
            entry = self.stick_entries.get(store_key)
            if entry is None or entry.state != "ACTIVE" or not entry.is_expired(at):
                continue
            target_node = store_key.split("\x1f", 2)[0]
            target_table = store_key.split("\x1f", 2)[1]
            if node_id is not None and target_node != node_id:
                continue
            if table_id is not None and target_table != table_id:
                continue
            if keys is not None and entry.key not in keys:
                continue
            self.stick_entries.delete(store_key)
            tombstone = Tombstone(
                table_id=entry.table_id,
                key=entry.key,
                incarnation=entry.incarnation,
                table_epoch=entry.table_epoch,
                version=entry.version + 1,
                deleted_at=at,
                batch_id="",
                reason="TTL_EXPIRED",
                node_id=target_node,
                client_identity_id=entry.client_identity_id,
            )
            self.tombstones.put(tombstone.store_key, tombstone)
            expired.append(entry)
        self.counters["entries_expired"] += len(expired)
        return expired

    def publish_expiry_batch(
        self,
        entries: list[StickEntry],
        *,
        at: int,
        source_node: str,
        table_id: str,
    ) -> SyncBatch:
        tombstones = [
            Tombstone(
                table_id=entry.table_id,
                key=entry.key,
                incarnation=entry.incarnation,
                table_epoch=entry.table_epoch,
                version=entry.version + 1,
                deleted_at=at,
                batch_id="",
                reason="TTL_EXPIRED_SYNC",
                node_id=source_node,
                client_identity_id=entry.client_identity_id,
            )
            for entry in entries
        ]
        batch = self.create_batch(
            source_node,
            table_id,
            "DELETE",
            at=at,
            table_epoch=self._replica(source_node, table_id).epoch,
            tombstones=tombstones,
        )
        for tombstone in batch.tombstones:
            tombstone.batch_id = batch.batch_id
        batch.checksum = batch.compute_checksum()
        self.sync_batches.put(batch.batch_id, batch)
        result = self.ingest_batch(batch, source_node, at)
        if not result["accepted"]:
            raise RuntimeError(f"expiry batch rejected: {result['code']}")
        return batch

    def receive_snapshot(self, snapshot: TableSnapshot, target_node: str, at: int) -> SyncBatch:
        self.table_snapshots.put(snapshot.snapshot_id, snapshot)
        self.sequences[snapshot.node_id] = max(
            self.sequences[snapshot.node_id], snapshot.base_sequence
        )
        batch = self.create_batch(
            snapshot.node_id,
            snapshot.table_id,
            "SNAPSHOT",
            at=at,
            table_epoch=snapshot.table_epoch,
            entries=snapshot.entries,
            snapshot_id=snapshot.snapshot_id,
        )
        result = self.ingest_batch(batch, target_node, at)
        batch.reject_code = result.get("code")
        return batch

    def deliver_stored_batch(self, batch_id: str, target_node: str, at: int) -> dict[str, Any]:
        batch = self.sync_batches.get(batch_id)
        if batch is None:
            self.counters["batch_payloads_evicted"] += 1
            return {"accepted": False, "code": "BATCH_PAYLOAD_EVICTED", "batch_id": batch_id}
        return self.ingest_batch(batch, target_node, at)

    def ingest_batch(self, batch: SyncBatch, target_node: str, at: int) -> dict[str, Any]:
        expected_checksum = batch.compute_checksum()
        if not batch.checksum or batch.checksum != expected_checksum:
            return self._reject_batch(
                batch, RejectCode.CHECKSUM_MISMATCH, at, {"expected": expected_checksum}
            )

        stored = self.sync_batches.get(batch.batch_id)
        if stored is not None and stored is not batch:
            if stored.checksum != batch.checksum:
                return self._reject_batch(
                    batch, RejectCode.BATCH_ID_REUSE, at, {"batch_id": batch.batch_id}
                )
            if stored.accepted:
                return {"accepted": True, "code": "IDEMPOTENT_REPLAY", "batch_id": batch.batch_id}

        replica = self.replicas.get((target_node, batch.table_id))
        if batch.kind not in {"HEALTH"} and replica is None:
            return self._reject_batch(batch, RejectCode.UNKNOWN_TABLE, at, {"target": target_node})

        if replica is not None and batch.kind != "RESET":
            high_water = replica.applied_sequences.get(batch.source_node, 0)
            if batch.sequence < high_water:
                return self._reject_batch(
                    batch,
                    RejectCode.STALE_SEQUENCE,
                    at,
                    {"sequence": batch.sequence, "high_water": high_water},
                )

        if batch.kind == "RESET":
            return self._apply_reset(batch, replica, target_node, at)

        for entry in batch.entries:
            code = self._validate_entry(entry, replica, at)
            if code:
                return self._reject_batch(batch, code, at, {"key": entry.key, "entry": entry.entry_id})

        for health in batch.health_updates:
            code = self._validate_health(health)
            if code:
                return self._reject_batch(batch, code, at, {"server": health.server_ref})

        for entry in batch.entries:
            self._commit_entry(replace(entry), target_node, replica, at)

        for tombstone in batch.tombstones:
            local_tombstone = replace(tombstone, node_id=target_node)
            self.tombstones.put(local_tombstone.store_key, local_tombstone)
            active_key = self.store_key(target_node, tombstone.table_id, tombstone.key)
            active = self.stick_entries.get(active_key)
            if active is not None and active.incarnation == tombstone.incarnation:
                self.stick_entries.delete(active_key)
                self.counters["entries_deleted_by_sync"] += 1

        for health in batch.health_updates:
            self._commit_health(health)

        if replica is not None:
            replica.applied_sequences[batch.source_node] = max(
                replica.applied_sequences.get(batch.source_node, 0), batch.sequence
            )
        batch.accepted = True
        batch.applied_at = at
        if target_node not in batch.applied_nodes:
            batch.applied_nodes.append(target_node)
        self.sync_batches.put(batch.batch_id, batch)
        self.counters["batches_accepted"] += 1
        return {"accepted": True, "code": "ACCEPTED", "batch_id": batch.batch_id}

    def _apply_reset(
        self,
        batch: SyncBatch,
        replica: Optional[TableReplica],
        target_node: str,
        at: int,
    ) -> dict[str, Any]:
        if replica is None:
            return self._reject_batch(batch, RejectCode.UNKNOWN_TABLE, at, {})
        if batch.table_epoch < replica.epoch:
            return self._reject_batch(
                batch,
                RejectCode.STALE_TABLE_EPOCH,
                at,
                {"batch_epoch": batch.table_epoch, "replica_epoch": replica.epoch},
            )
        if replica.last_reset_batch == batch.batch_id:
            return {"accepted": True, "code": "IDEMPOTENT_RESET", "batch_id": batch.batch_id}

        clear_before = batch.clear_before_ms if batch.clear_before_ms is not None else at
        prefix = f"{target_node}\x1f{batch.table_id}\x1f"
        removed = 0
        for store_key in list(self.stick_entries.keys()):
            if not store_key.startswith(prefix):
                continue
            entry = self.stick_entries.get(store_key)
            if entry is None or entry.created_at > clear_before:
                continue
            self.stick_entries.delete(store_key)
            removed += 1
            tombstone = Tombstone(
                table_id=entry.table_id,
                key=entry.key,
                incarnation=entry.incarnation,
                table_epoch=batch.table_epoch,
                version=entry.version + 1,
                deleted_at=at,
                batch_id=batch.batch_id,
                reason="TABLE_RESET_PROPAGATION",
                node_id=target_node,
                client_identity_id=entry.client_identity_id,
            )
            self.tombstones.put(tombstone.store_key, tombstone)

        for store_key in list(self.stick_entries.keys()):
            if not store_key.startswith(prefix):
                continue
            entry = self.stick_entries.get(store_key)
            if entry is not None and entry.table_epoch < batch.table_epoch:
                entry.table_epoch = batch.table_epoch
                self.stick_entries.put(store_key, entry)

        for source_tombstone in batch.tombstones:
            local = replace(source_tombstone, node_id=target_node, table_epoch=batch.table_epoch)
            self.tombstones.put(local.store_key, local)

        replica.epoch = batch.table_epoch
        replica.reset_watermark = clear_before
        replica.last_reset_batch = batch.batch_id
        replica.applied_sequences[batch.source_node] = max(
            replica.applied_sequences.get(batch.source_node, 0), batch.sequence
        )
        batch.accepted = True
        batch.applied_at = at
        if target_node not in batch.applied_nodes:
            batch.applied_nodes.append(target_node)
        self.sync_batches.put(batch.batch_id, batch)
        self.counters["resets_applied"] += 1
        self.counters["entries_cleared_by_reset"] += removed
        self.convergence_events.append(
            {
                "at": at,
                "event": "reset_applied",
                "node": target_node,
                "table": batch.table_id,
                "epoch": batch.table_epoch,
                "removed": removed,
            }
        )
        return {"accepted": True, "code": "RESET_APPLIED", "removed": removed, "batch_id": batch.batch_id}

    def _validate_entry(
        self,
        entry: StickEntry,
        replica: Optional[TableReplica],
        at: int,
    ) -> Optional[str]:
        if replica is None:
            return RejectCode.UNKNOWN_TABLE
        if entry.table_id != replica.table_id:
            return RejectCode.UNKNOWN_TABLE
        if entry.is_expired(at):
            return RejectCode.ENTRY_EXPIRED

        for tombstone in self.tombstones.values():
            if (
                tombstone.node_id == replica.node_id
                and tombstone.table_id == entry.table_id
                and tombstone.key == entry.key
                and tombstone.incarnation >= entry.incarnation
            ):
                return RejectCode.DELETED_RESURRECTION

        lease = self.address_leases.get(entry.source_address)
        if lease is not None and entry.address_epoch < lease.allocation_epoch:
            return RejectCode.ADDRESS_EPOCH

        server = self.server_map.get(entry.server_ref)
        if server is None:
            return RejectCode.UNKNOWN_TABLE
        if entry.server_generation < server.generation:
            return RejectCode.SERVER_GENERATION
        if (
            entry.server_generation == server.generation
            and entry.backend_generation != server.backend_generation
        ):
            return RejectCode.CLIENT_IDENTITY

        if entry.table_epoch < replica.epoch:
            post_reset = (
                replica.reset_watermark is not None
                and entry.created_at > replica.reset_watermark
            )
            if not post_reset:
                return RejectCode.STALE_TABLE_EPOCH

        active_key = self.store_key(replica.node_id, entry.table_id, entry.key)
        active = self.stick_entries.get(active_key)
        if active is not None:
            if entry.incarnation < active.incarnation:
                return RejectCode.STALE_ENTRY_INCARNATION
            if (
                entry.incarnation == active.incarnation
                and entry.version < active.version
            ):
                return RejectCode.STALE_ENTRY_INCARNATION
            if (
                entry.incarnation == active.incarnation
                and entry.client_identity_id != active.client_identity_id
            ):
                return RejectCode.CLIENT_IDENTITY
        return None

    def _commit_entry(
        self,
        entry: StickEntry,
        target_node: str,
        replica: TableReplica,
        at: int,
    ) -> None:
        if entry.table_epoch < replica.epoch:
            entry.table_epoch = replica.epoch
            self.counters["post_reset_entries_normalized"] += 1
        entry.state = "ACTIVE"
        entry.last_seen_at = max(entry.last_seen_at, at)
        self.stick_entries.put(self.store_key(target_node, entry.table_id, entry.key), entry)
        self.counters["entries_applied"] += 1

    def _validate_health(self, health: HealthRecord) -> Optional[str]:
        current = self.server_map.get(health.server_ref)
        if current is None:
            return RejectCode.UNKNOWN_TABLE
        if health.server_generation < current.generation:
            return RejectCode.STALE_HEALTH_GENERATION
        if health.server_generation == current.generation:
            if health.health_epoch < current.health_epoch:
                return RejectCode.STALE_HEALTH_EPOCH
            if (
                health.health_epoch == current.health_epoch
                and health.observed_at < current.observed_at
            ):
                return RejectCode.STALE_HEALTH_EPOCH
        return None

    def _commit_health(self, health: HealthRecord) -> None:
        server = self.server_map.get(health.server_ref)
        if server is None:
            return
        try:
            server.health = HealthState(health.health)
        except ValueError:
            server.health = HealthState.DOWN
        server.health_epoch = max(server.health_epoch, health.health_epoch)
        server.observed_at = max(server.observed_at, health.observed_at)
        self.server_map.put(server.ref, server)
        self.counters["health_updates_applied"] += 1

    def _reject_batch(
        self,
        batch: SyncBatch,
        code: str,
        at: int,
        details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        batch.accepted = False
        batch.reject_code = code
        batch.applied_at = at
        self.sync_batches.put(batch.batch_id, batch)
        self.rejection_counts[code] += 1
        self.counters["batches_rejected"] += 1
        self.add_finding(code, at, batch.source_node, {"batch_id": batch.batch_id, **(details or {})})
        return {"accepted": False, "code": code, "batch_id": batch.batch_id, "details": details or {}}

    def route_request(self, request: Request, now: Optional[int] = None) -> Decision:
        at = request.at if now is None else now
        replica = self.replicas.get((request.node_id, request.table_id))
        decision = Decision(
            request_id=request.request_id,
            at=at,
            node_id=request.node_id,
            table_id=request.table_id,
            key=request.key,
            client_id=request.client_id,
            status="",
            sticky_hit=False,
            reason_code="",
        )
        if replica is None:
            decision.status = "REJECTED"
            decision.reason_code = RejectCode.UNKNOWN_TABLE
            self._record_decision(decision, request)
            return decision

        active_key = self.store_key(request.node_id, request.table_id, request.key)
        entry = self.stick_entries.get(active_key)
        routable, reason = self._entry_routable(entry, request, replica, at)

        if entry is not None and routable:
            if request.client_id != entry.client_identity_id:
                routable = False
                reason = RejectCode.CLIENT_IDENTITY
            elif request.address_epoch != entry.address_epoch:
                routable = False
                reason = RejectCode.ADDRESS_EPOCH

        if entry is not None and routable:
            entry.last_seen_at = at
            entry.hit_count += 1
            self.stick_entries.put(active_key, entry)
            server = self.server_map.get(entry.server_ref)
            decision.status = DecisionStatus.HIT.value
            decision.sticky_hit = True
            decision.backend_id = entry.backend_id
            decision.server_id = entry.server_id
            decision.server_generation = entry.server_generation
            decision.table_epoch = entry.table_epoch
            decision.reason_code = "STICK_TABLE_HIT"
            decision.latency_ms = 0
            if server is not None and not server.admitting():
                self.counters["offline_sticky_hits"] += 1
            self._record_decision(decision, request)
            return decision

        if entry is not None:
            self.rejection_counts[reason] += 1
            self.counters["stale_stick_lookups_blocked"] += 1

        server = self._select_server(request, at)
        if server is None:
            decision.status = DecisionStatus.REJECTED.value
            decision.reason_code = RejectCode.NO_HEALTHY
            self._record_decision(decision, request)
            return decision

        incarnation = 1
        version = 1
        if entry is not None:
            incarnation = entry.incarnation + 1
            version = entry.version + 1
        for tombstone in self.tombstones.values():
            if (
                tombstone.node_id == request.node_id
                and tombstone.table_id == request.table_id
                and tombstone.key == request.key
                and tombstone.incarnation >= incarnation
            ):
                incarnation = tombstone.incarnation + 1
                version = max(version, tombstone.version + 1)

        new_entry = StickEntry(
            entry_id=f"entry-{request.node_id}-{request.table_id}-{request.key}-{at}-{incarnation}",
            table_id=request.table_id,
            key=request.key,
            key_type=request.key_type,
            client_identity_id=request.client_id,
            source_address=request.source_ip,
            address_epoch=request.address_epoch,
            backend_id=server.backend_id,
            server_id=server.server_id,
            server_generation=server.generation,
            backend_generation=server.backend_generation,
            table_epoch=replica.epoch,
            created_at=at,
            expires_at=at + self.default_ttl_ms,
            incarnation=incarnation,
            version=version,
            cookie_key=request.cookie,
            origin_node=request.node_id,
            last_seen_at=at,
            hit_count=1,
        )
        self.stick_entries.put(active_key, replace(new_entry))
        batch = self.create_batch(
            request.node_id,
            request.table_id,
            "UPSERT",
            at=at,
            table_epoch=replica.epoch,
            entries=[new_entry],
        )
        decision.status = DecisionStatus.MISS_REBIND.value
        decision.sticky_hit = False
        decision.backend_id = server.backend_id
        decision.server_id = server.server_id
        decision.server_generation = server.generation
        decision.table_epoch = replica.epoch
        decision.reason_code = reason if reason not in {"NO_ENTRY", ""} else "NEW_PERSISTENCE_BINDING"
        decision.batch_id = batch.batch_id
        if request.fault_at is not None:
            latency = max(0, at - request.fault_at)
            decision.latency_ms = latency
            self.rebind_latencies_ms.append(latency)
        self._record_decision(decision, request)
        return decision

    def _entry_routable(
        self,
        entry: Optional[StickEntry],
        request: Request,
        replica: TableReplica,
        at: int,
    ) -> tuple[bool, str]:
        if entry is None:
            return False, "NO_ENTRY"
        if entry.state != "ACTIVE":
            return False, RejectCode.DELETED_RESURRECTION
        if entry.table_epoch < replica.epoch:
            post_reset = replica.reset_watermark is not None and entry.created_at > replica.reset_watermark
            if not post_reset:
                return False, RejectCode.STALE_TABLE_EPOCH
        lease = self.address_leases.get(entry.source_address)
        if lease is not None and entry.address_epoch < lease.allocation_epoch:
            return False, RejectCode.ADDRESS_EPOCH
        if entry.is_expired(at):
            return False, RejectCode.ENTRY_EXPIRED
        server = self.server_map.get(entry.server_ref)
        if server is None:
            return False, RejectCode.UNKNOWN_TABLE
        if entry.server_generation != server.generation:
            return False, RejectCode.SERVER_GENERATION
        if entry.backend_generation != server.backend_generation:
            return False, RejectCode.CLIENT_IDENTITY
        if not server.admitting():
            return False, RejectCode.BACKEND_UNHEALTHY
        return True, "OK"

    def _select_server(self, request: Request, at: int) -> Optional[ServerRecord]:
        candidates = [
            server
            for server in self.server_map.values()
            if server.backend_id == request.backend_id and server.admitting()
        ]
        if not candidates:
            return None
        if request.preferred_server_id:
            preferred = next(
                (server for server in candidates if server.server_id == request.preferred_server_id),
                None,
            )
            if preferred is not None:
                return preferred
        node = self.nodes.get(request.node_id)
        if node is not None:
            local = [server for server in candidates if server.site_id == node.site_id]
            if local:
                candidates = local
        candidates.sort(key=lambda server: (server.server_id, server.generation, server.address))
        digest = checksum(f"{request.client_id}|{request.backend_id}|{request.node_id}")
        index = int(digest[:12], 16) % len(candidates)
        return candidates[index]

    def create_waiting(self, request: Request, at: int, timeout_ms: int = 3_000) -> WaitingConnection:
        connection_id = f"wait-{request.request_id}"
        waiting = WaitingConnection(
            connection_id=connection_id,
            request_id=request.request_id,
            node_id=request.node_id,
            table_id=request.table_id,
            key=request.key,
            client_id=request.client_id,
            arrived_at=at,
            deadline_at=at + timeout_ms,
            request=request,
        )
        self.waiting_connections.put(connection_id, waiting)
        self.counters["waiting_created"] += 1
        return waiting

    def resolve_waiting(self, connection_id: str, at: int) -> Decision:
        waiting = self.waiting_connections.pop(connection_id)
        if waiting is None:
            raise KeyError(connection_id)
        if at > waiting.deadline_at:
            self.counters["waiting_timeouts"] += 1
            decision = Decision(
                request_id=waiting.request_id,
                at=at,
                node_id=waiting.node_id,
                table_id=waiting.table_id,
                key=waiting.key,
                client_id=waiting.client_id,
                status=DecisionStatus.TIMEOUT.value,
                sticky_hit=False,
                reason_code=RejectCode.WAITING_TIMEOUT,
                waiting_id=connection_id,
                latency_ms=at - waiting.arrived_at,
            )
            self._record_decision(decision, waiting.request)
            return decision
        decision = self.route_request(waiting.request, now=at)
        decision.waiting_id = connection_id
        decision.latency_ms = at - waiting.arrived_at
        return decision

    def expire_waiting(self, at: int) -> list[str]:
        timed_out: list[str] = []
        for connection_id, waiting in list(self.waiting_connections.items()):
            if waiting.status == "WAITING" and at >= waiting.deadline_at:
                self.waiting_connections.delete(connection_id)
                timed_out.append(connection_id)
                self.counters["waiting_timeouts"] += 1
        return timed_out

    def track_client(self, client_id: str) -> None:
        self.tracked_clients.add(client_id)
        self.client_trace.setdefault(client_id, [])

    def _record_decision(self, decision: Decision, request: Request) -> None:
        self.decisions.append(decision)
        self.counters["requests_total"] += 1
        if request.key:
            self.counters["persistence_requests"] += 1
        if decision.sticky_hit:
            self.counters["sticky_hits"] += 1
        if decision.status == DecisionStatus.MISS_REBIND.value:
            self.counters["rebinds"] += 1
        if decision.sticky_hit:
            server = self.server_map.get(f"{decision.backend_id}/{decision.server_id}")
            if server is None or not server.admitting():
                self.counters["offline_sticky_hits"] += 1
        if decision.client_id in self.tracked_clients:
            server_ref = f"{decision.backend_id}/{decision.server_id}#gen{decision.server_generation}"
            self.client_trace.setdefault(decision.client_id, []).append(
                {
                    "at": decision.at,
                    "node": decision.node_id,
                    "status": decision.status,
                    "sticky_hit": decision.sticky_hit,
                    "server_ref": server_ref,
                    "reason": decision.reason_code,
                }
            )
            previous = self.last_client_server.get(decision.client_id)
            if previous is not None and previous != server_ref and decision.server_id:
                self.binding_change_counts[decision.client_id] += 1
            if decision.server_id:
                self.last_client_server[decision.client_id] = server_ref

    def add_finding(self, code: str, at: int, node_id: str, details: dict[str, Any]) -> None:
        self.findings.append(
            {"code": code, "at": at, "node_id": node_id, "details": details}
        )

    def _replica(self, node_id: str, table_id: str) -> TableReplica:
        replica = self.replicas.get((node_id, table_id))
        if replica is None:
            raise KeyError(f"unknown replica {node_id}/{table_id}")
        return replica

    def audit_invariants(self, at: Optional[int] = None) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []
        bindings: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
        audit_at = at if at is not None else 10**12

        for store_key, entry in self.stick_entries.items():
            parts = store_key.split("\x1f", 2)
            target_node = parts[0] if parts else entry.origin_node
            target_table = parts[1] if len(parts) > 1 else entry.table_id
            if entry.state != "ACTIVE":
                continue
            if entry.is_expired(audit_at):
                violations.append({"code": "ACTIVE_ENTRY_EXPIRED", "key": store_key})
            replica = self.replicas.get((target_node, target_table))
            if replica is not None and entry.table_epoch != replica.epoch:
                violations.append(
                    {"code": "TABLE_EPOCH_DIVERGENCE", "key": store_key, "entry_epoch": entry.table_epoch, "replica_epoch": replica.epoch}
                )
            lease = self.address_leases.get(entry.source_address)
            if lease is not None and entry.address_epoch < lease.allocation_epoch:
                violations.append({"code": "ADDRESS_REUSE_BINDING", "key": store_key})
            server = self.server_map.get(entry.server_ref)
            if server is None:
                violations.append({"code": "MISSING_SERVER", "key": store_key, "server": entry.server_ref})
            else:
                if entry.server_generation != server.generation:
                    violations.append({"code": "SERVER_GENERATION_MISMATCH", "key": store_key})
                if not server.admitting():
                    violations.append({"code": "STICK_ENTRY_TO_NON_ADMITTING_SERVER", "key": store_key, "server": server.ref})
            bindings.setdefault((entry.table_id, entry.key), set()).add(entry.identity_tuple())

        for logical_key, identities in bindings.items():
            if len(identities) > 1:
                violations.append(
                    {"code": "MULTIPLE_IDENTITIES_FOR_PERSISTENCE_KEY", "key": logical_key, "identities": list(identities)}
                )

        for store in (
            self.stick_entries,
            self.sync_batches,
            self.waiting_connections,
            self.server_map,
            self.table_snapshots,
        ):
            usage = store.usage()
            if usage["entries"] > usage["max_entries"]:
                violations.append({"code": "STORE_ENTRY_LIMIT_VIOLATION", "store": store.name})
            if usage["max_bytes"] is not None and usage["estimated_bytes"] > usage["max_bytes"]:
                violations.append({"code": "STORE_BYTE_LIMIT_VIOLATION", "store": store.name})
        return violations

    def memory_report(self) -> dict[str, Any]:
        stores = [
            self.stick_entries.usage(),
            self.sync_batches.usage(),
            self.waiting_connections.usage(),
            self.server_map.usage(),
            self.table_snapshots.usage(),
            self.tombstones.usage(),
            self.address_leases.usage(),
            self.client_identities.usage(),
        ]
        return {
            "stores": stores,
            "decision_ring_entries": len(self.decisions),
            "finding_ring_entries": len(self.findings),
            "total_estimated_bytes": sum(store["estimated_bytes"] for store in stores),
        }

    def metrics(self) -> dict[str, Any]:
        persistence = int(self.counters["persistence_requests"])
        hits = int(self.counters["sticky_hits"])
        return {
            "requests_total": int(self.counters["requests_total"]),
            "persistence_requests": persistence,
            "sticky_hits": hits,
            "persistence_hit_ratio": round(hits / persistence, 6) if persistence else 1.0,
            "rebinds": int(self.counters["rebinds"]),
            "offline_sticky_hits": int(self.counters["offline_sticky_hits"]),
            "batches_accepted": int(self.counters["batches_accepted"]),
            "batches_rejected": int(self.counters["batches_rejected"]),
            "rejection_counts": dict(self.rejection_counts),
            "waiting_created": int(self.counters["waiting_created"]),
            "waiting_timeouts": int(self.counters["waiting_timeouts"]),
            "entries_expired": int(self.counters["entries_expired"]),
            "resets_applied": int(self.counters["resets_applied"]),
            "entries_cleared_by_reset": int(self.counters["entries_cleared_by_reset"]),
            "binding_change_counts": dict(self.binding_change_counts),
            "rebind_latencies_ms": list(self.rebind_latencies_ms),
        }
