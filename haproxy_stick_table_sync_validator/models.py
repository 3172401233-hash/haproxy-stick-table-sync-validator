from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from .hashing import checksum


class KeyType(str, Enum):
    SRC_IP = "src_ip"
    COOKIE = "cookie"
    COMPOSITE = "composite"


class HealthState(str, Enum):
    UP = "UP"
    DOWN = "DOWN"
    DRAINING = "DRAINING"
    MAINTENANCE = "MAINTENANCE"


class EntryState(str, Enum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    DELETED = "DELETED"
    SUPERSEDED = "SUPERSEDED"


class NodeStateName(str, Enum):
    ONLINE = "ONLINE"
    PARTITIONED = "PARTITIONED"
    RECOVERING = "RECOVERING"
    FENCED = "FENCED"


class DecisionStatus(str, Enum):
    HIT = "HIT"
    MISS_REBIND = "MISS_REBIND"
    WAITING = "WAITING"
    REJECTED = "REJECTED"
    TIMEOUT = "TIMEOUT"


class RejectCode:
    CHECKSUM_MISMATCH = "BATCH_CHECKSUM_MISMATCH"
    BATCH_ID_REUSE = "BATCH_ID_REUSE_CONFLICT"
    STALE_SEQUENCE = "STALE_BATCH_SEQUENCE"
    UNKNOWN_TABLE = "UNKNOWN_STICK_TABLE"
    STALE_TABLE_EPOCH = "STALE_TABLE_EPOCH"
    ENTRY_EXPIRED = "PERSISTENCE_ENTRY_EXPIRED"
    DELETED_RESURRECTION = "RESURRECTED_DELETED_ENTRY"
    ADDRESS_EPOCH = "SOURCE_ADDRESS_EPOCH_MISMATCH"
    SERVER_GENERATION = "SERVER_IDENTITY_GENERATION_REUSED"
    STALE_HEALTH_GENERATION = "STALE_HEALTH_SERVER_GENERATION"
    STALE_HEALTH_EPOCH = "STALE_HEALTH_EPOCH"
    STALE_ENTRY_INCARNATION = "STALE_ENTRY_INCARNATION"
    CLIENT_IDENTITY = "CLIENT_IDENTITY_CONFLICT"
    BACKEND_UNHEALTHY = "BACKEND_NOT_ADMITTING"
    NO_HEALTHY = "NO_HEALTHY_BACKEND"
    WAITING_TIMEOUT = "WAITING_CONNECTION_TIMEOUT"
    CAPACITY = "MEMORY_CAPACITY_EXCEEDED"


@dataclass
class ClientIdentity:
    client_id: str
    source_address: str
    address_epoch: int
    cookie_key: Optional[str] = None
    created_at: int = 0


@dataclass
class AddressLease:
    address: str
    owner_client_id: Optional[str]
    allocation_epoch: int
    allocated_at: int
    released_at: Optional[int] = None
    reuse_count: int = 0


@dataclass
class ServerRecord:
    backend_id: str
    server_id: str
    generation: int
    address: str
    site_id: str
    health: HealthState = HealthState.UP
    health_epoch: int = 1
    backend_generation: int = 1
    drain_epoch: int = 0
    admission_epoch: int = 1
    observed_at: int = 0

    @property
    def ref(self) -> str:
        return f"{self.backend_id}/{self.server_id}"

    def admitting(self) -> bool:
        return self.health == HealthState.UP and self.drain_epoch == 0


@dataclass
class StickEntry:
    table_id: str
    key: str
    key_type: str
    client_identity_id: str
    source_address: str
    address_epoch: int
    backend_id: str
    server_id: str
    server_generation: int
    backend_generation: int
    table_epoch: int
    created_at: int
    expires_at: int
    entry_id: str = ""
    incarnation: int = 1
    version: int = 1
    cookie_key: Optional[str] = None
    origin_node: str = ""
    last_seen_at: int = 0
    hit_count: int = 0
    state: str = EntryState.ACTIVE.value

    @property
    def server_ref(self) -> str:
        return f"{self.backend_id}/{self.server_id}"

    def identity_tuple(self) -> tuple[Any, ...]:
        return (
            self.table_id,
            self.key,
            self.client_identity_id,
            self.backend_id,
            self.server_id,
            self.server_generation,
            self.backend_generation,
            self.table_epoch,
            self.address_epoch,
            self.incarnation,
        )

    def is_expired(self, at: int) -> bool:
        return at >= self.expires_at

    def checksum(self) -> str:
        payload = {
            name: getattr(self, name)
            for name in (
                "table_id",
                "key",
                "key_type",
                "client_identity_id",
                "source_address",
                "address_epoch",
                "backend_id",
                "server_id",
                "server_generation",
                "backend_generation",
                "table_epoch",
                "created_at",
                "expires_at",
                "incarnation",
                "version",
                "cookie_key",
                "origin_node",
            )
        }
        return checksum(payload)


@dataclass
class Tombstone:
    table_id: str
    key: str
    incarnation: int
    table_epoch: int
    version: int
    deleted_at: int
    batch_id: str
    reason: str
    node_id: str = ""
    client_identity_id: Optional[str] = None

    @property
    def store_key(self) -> str:
        return f"{self.node_id}\x1f{self.table_id}\x1f{self.key}\x1finc{self.incarnation}"


@dataclass
class HealthRecord:
    backend_id: str
    server_id: str
    server_generation: int
    health: str
    health_epoch: int
    observed_at: int
    source_node: str
    batch_id: str = ""

    @property
    def server_ref(self) -> str:
        return f"{self.backend_id}/{self.server_id}"

    def checksum(self) -> str:
        return checksum(
            {
                "backend_id": self.backend_id,
                "server_id": self.server_id,
                "server_generation": self.server_generation,
                "health": self.health,
                "health_epoch": self.health_epoch,
                "observed_at": self.observed_at,
                "source_node": self.source_node,
            }
        )


@dataclass
class SyncBatch:
    batch_id: str
    table_id: str
    source_node: str
    sequence: int
    created_at: int
    kind: str
    table_epoch: int
    checksum: str = ""
    peer_term: int = 1
    clear_before_ms: Optional[int] = None
    snapshot_id: Optional[str] = None
    entries: list[StickEntry] = field(default_factory=list)
    tombstones: list[Tombstone] = field(default_factory=list)
    health_updates: list[HealthRecord] = field(default_factory=list)
    accepted: Optional[bool] = None
    reject_code: Optional[str] = None
    applied_at: Optional[int] = None
    applied_nodes: list[str] = field(default_factory=list)

    def compute_checksum(self) -> str:
        return checksum(
            {
                "batch_id": self.batch_id,
                "table_id": self.table_id,
                "source_node": self.source_node,
                "sequence": self.sequence,
                "created_at": self.created_at,
                "kind": self.kind,
                "table_epoch": self.table_epoch,
                "peer_term": self.peer_term,
                "clear_before_ms": self.clear_before_ms,
                "snapshot_id": self.snapshot_id,
                "entries": [entry.checksum() for entry in self.entries],
                "tombstones": [
                    {
                        "table_id": item.table_id,
                        "key": item.key,
                        "incarnation": item.incarnation,
                        "table_epoch": item.table_epoch,
                        "version": item.version,
                        "deleted_at": item.deleted_at,
                        "batch_id": item.batch_id,
                        "reason": item.reason,
                    }
                    for item in self.tombstones
                ],
                "health_updates": [item.checksum() for item in self.health_updates],
            }
        )


@dataclass
class TableSnapshot:
    snapshot_id: str
    table_id: str
    node_id: str
    table_epoch: int
    taken_at: int
    base_sequence: int
    entry_count: int
    checksum: str
    entries: list[StickEntry] = field(default_factory=list)


@dataclass
class WaitingConnection:
    connection_id: str
    request_id: str
    node_id: str
    table_id: str
    key: str
    client_id: str
    arrived_at: int
    deadline_at: int
    status: str = DecisionStatus.WAITING.value
    reason: str = "AWAITING_BINDING_RECONCILIATION"
    request: Optional["Request"] = None


@dataclass
class Request:
    request_id: str
    at: int
    node_id: str
    table_id: str
    key: str
    client_id: str
    source_ip: str
    address_epoch: int = 1
    key_type: str = KeyType.COOKIE.value
    cookie: Optional[str] = None
    backend_id: str = "payments"
    fault_at: Optional[int] = None
    wait_for_reconciliation: bool = False
    preferred_server_id: Optional[str] = None


@dataclass
class Decision:
    request_id: str
    at: int
    node_id: str
    table_id: str
    key: str
    client_id: str
    status: str
    sticky_hit: bool
    backend_id: str = ""
    server_id: str = ""
    server_generation: int = 0
    table_epoch: int = 0
    reason_code: str = ""
    batch_id: Optional[str] = None
    waiting_id: Optional[str] = None
    latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "at": self.at,
            "node_id": self.node_id,
            "table_id": self.table_id,
            "key": self.key,
            "client_id": self.client_id,
            "status": self.status,
            "sticky_hit": self.sticky_hit,
            "backend_id": self.backend_id,
            "server_id": self.server_id,
            "server_generation": self.server_generation,
            "table_epoch": self.table_epoch,
            "reason_code": self.reason_code,
            "batch_id": self.batch_id,
            "waiting_id": self.waiting_id,
            "latency_ms": self.latency_ms,
        }


@dataclass
class NodeState:
    node_id: str
    site_id: str
    state: str = NodeStateName.ONLINE.value
    partitioned: bool = False
    partition_until: Optional[int] = None
    peer_generation: int = 1
    last_heartbeat_at: int = 0


@dataclass
class TableReplica:
    node_id: str
    table_id: str
    key_type: str
    epoch: int
    reset_watermark: Optional[int] = None
    last_reset_batch: Optional[str] = None
    applied_sequences: dict[str, int] = field(default_factory=dict)
