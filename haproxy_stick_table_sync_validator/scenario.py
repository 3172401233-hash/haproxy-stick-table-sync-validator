from __future__ import annotations

import heapq
import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .bounded import CapacityExceeded, MemoryLimits
from .config_audit import audit_config_file, audit_haproxy_config
from .engine import SafeStickCluster
from .hashing import checksum
from .legacy import LegacyStickCluster, LegacyEntry
from .models import (
    HealthRecord,
    HealthState,
    KeyType,
    Request,
    RejectCode,
    StickEntry,
    SyncBatch,
    TableSnapshot,
)
from .slo import evaluate_slo

COOKIE_TABLE = "payments-cookie"
SRC_TABLE = "payments-src"
CONFIG_PATH = Path(__file__).resolve().parent.parent / "configs" / "haproxy-stick-table-safe.cfg"


@dataclass(frozen=True)
class TrafficClient:
    client_id: str
    node_id: str
    server_id: str
    source_ip: str
    cookie: str


@dataclass(frozen=True)
class TrafficPlan:
    requests: list[Request]
    clients: list[TrafficClient]


def build_traffic_plan(count: int = 12_000, seed: int = 82300, horizon_ms: int = 4_000) -> TrafficPlan:
    rng = random.Random(seed)
    client_count = max(24, min(240, count // 40))
    clients: list[TrafficClient] = []
    for index in range(client_count):
        node_id = "alpha" if index % 2 == 0 else "beta"
        server_id = "s2" if node_id == "alpha" else "s3"
        clients.append(
            TrafficClient(
                client_id=f"baseline-client-{index:03d}-{seed}",
                node_id=node_id,
                server_id=server_id,
                source_ip=f"10.40.{index // 256}.{index % 256 + 1}",
                cookie=f"baseline-cookie-{index:03d}-{seed}-v1",
            )
        )

    requests: list[Request] = []
    for index in range(count):
        client = rng.choice(clients)
        at = int(index * horizon_ms / max(1, count)) + rng.randrange(0, 18)
        requests.append(
            Request(
                request_id=f"load-{seed}-{index:06d}",
                at=min(at, horizon_ms + 20),
                node_id=client.node_id,
                table_id=COOKIE_TABLE,
                key=client.cookie,
                client_id=client.client_id,
                source_ip=client.source_ip,
                address_epoch=1,
                key_type=KeyType.COOKIE.value,
                cookie=client.cookie,
                preferred_server_id=client.server_id,
            )
        )
    requests.sort(key=lambda item: (item.at, item.request_id))
    return TrafficPlan(requests=requests, clients=clients)


def canonical_request(
    request_id: str,
    at: int,
    node_id: str,
    table_id: str,
    key: str,
    client_id: str,
    source_ip: str,
    *,
    address_epoch: int = 1,
    key_type: str = KeyType.COOKIE.value,
    cookie: Optional[str] = None,
    fault_at: Optional[int] = None,
    preferred_server_id: Optional[str] = None,
    wait: bool = False,
) -> Request:
    return Request(
        request_id=request_id,
        at=at,
        node_id=node_id,
        table_id=table_id,
        key=key,
        client_id=client_id,
        source_ip=source_ip,
        address_epoch=address_epoch,
        key_type=key_type,
        cookie=cookie if cookie is not None else (key if key_type == KeyType.COOKIE.value else None),
        fault_at=fault_at,
        preferred_server_id=preferred_server_id,
        wait_for_reconciliation=wait,
    )


def stale_entry(
    *,
    entry_id: str,
    table_id: str,
    key: str,
    key_type: str,
    client_id: str,
    source_ip: str,
    address_epoch: int,
    server_id: str,
    expires_at: int,
    created_at: int = -1000,
    table_epoch: int = 100,
    server_generation: int = 1,
) -> StickEntry:
    return StickEntry(
        entry_id=entry_id,
        table_id=table_id,
        key=key,
        key_type=key_type,
        client_identity_id=client_id,
        source_address=source_ip,
        address_epoch=address_epoch,
        backend_id="payments",
        server_id=server_id,
        server_generation=server_generation,
        backend_generation=1,
        table_epoch=table_epoch,
        created_at=created_at,
        expires_at=expires_at,
        incarnation=1,
        version=1,
        origin_node="gamma",
    )


@dataclass
class CanonicalResult:
    seed: int
    load_requests: int
    passed: bool
    gates: list[dict[str, Any]]
    metrics: dict[str, Any]
    violations: list[dict[str, Any]]
    timeline: list[dict[str, Any]]
    reset_convergence_ms: int
    engine: Optional[SafeStickCluster] = None
    legacy: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": "safe",
            "seed": self.seed,
            "load_requests": self.load_requests,
            "status": "PASS" if self.passed else "FAIL",
            "gates": self.gates,
            "metrics": self.metrics,
            "violations": self.violations,
            "timeline": self.timeline,
            "reset_convergence_ms": self.reset_convergence_ms,
        }


class SafeCanonicalRunner:
    def __init__(self, load_requests: int = 12_000, seed: int = 82300) -> None:
        self.load_requests = load_requests
        self.seed = seed
        self.engine = SafeStickCluster(MemoryLimits(), seed=seed)
        self.plan = build_traffic_plan(load_requests, seed)
        self.events: list[tuple[int, int, str, dict[str, Any]]] = []
        self.serial = 0
        self.timeline: list[dict[str, Any]] = []
        self.reset_clear_at = 700
        self.reset_converged_at = 1100

    def schedule(self, at: int, kind: str, **payload: Any) -> None:
        heapq.heappush(self.events, (at, self.serial, kind, payload))
        self.serial += 1

    def log(self, **entry: Any) -> None:
        self.timeline.append(entry)

    def propagate(self, batch_id: str, source_node: str, at: int, delay: int = 40) -> None:
        for node_id in self.engine.nodes:
            if node_id != source_node:
                self.schedule(at + delay, "deliver_batch", batch_id=batch_id, target_node=node_id)

    def setup(self) -> None:
        engine = self.engine
        engine.add_node("alpha", "site-a")
        engine.add_node("beta", "site-b")
        engine.add_node("gamma", "site-a")
        for node_id in engine.nodes:
            engine.add_table(node_id, COOKIE_TABLE, KeyType.COOKIE.value, epoch=100)
            engine.add_table(node_id, SRC_TABLE, KeyType.SRC_IP.value, epoch=100)

        engine.register_server(at=0, backend_id="payments", server_id="s1", generation=1,
                              address="10.10.0.11:8080", site_id="site-a",
                              health=HealthState.UP, health_epoch=3)
        engine.register_server(at=0, backend_id="payments", server_id="s2", generation=1,
                              address="10.10.0.12:8080", site_id="site-a",
                              health=HealthState.UP, health_epoch=2)
        engine.register_server(at=0, backend_id="payments", server_id="s3", generation=1,
                              address="10.20.0.13:8080", site_id="site-b",
                              health=HealthState.UP, health_epoch=2)

        for client in self.plan.clients:
            engine.allocate_address(client.source_ip, client.client_id, 0, 1)
            engine.register_client(client.client_id, client.source_ip, 1, 0, client.cookie)
            for node_id in engine.nodes:
                engine.seed_entry(
                    at=0,
                    node_id=node_id,
                    table_id=COOKIE_TABLE,
                    key=client.cookie,
                    client_id=client.client_id,
                    source_address=client.source_ip,
                    address_epoch=1,
                    backend_id="payments",
                    server_id=client.server_id,
                    server_generation=1,
                    table_epoch=100,
                    expires_at=3_600_000,
                    cookie_key=client.cookie,
                )

        engine.allocate_address("203.0.113.11", "alice-82300", 0, 1)
        engine.allocate_address("203.0.113.10", "bob-old-82300", 0, 1)
        engine.allocate_address("203.0.113.21", "dave-reuse-82300", 0, 1)
        engine.register_client("alice-82300", "203.0.113.11", 1, 0, "alice-cookie-v1-82300")
        engine.register_client("bob-old-82300", "203.0.113.10", 1, 0)
        engine.register_client("dave-reuse-82300", "203.0.113.21", 1, 0, "dave-cookie-82300")

        for node_id in engine.nodes:
            engine.seed_entry(
                at=0, node_id=node_id, table_id=COOKIE_TABLE, key="alice-cookie-v1-82300",
                client_id="alice-82300", source_address="203.0.113.11", address_epoch=1,
                backend_id="payments", server_id="s1", server_generation=1, table_epoch=100,
                expires_at=120_000, cookie_key="alice-cookie-v1-82300",
            )
            engine.seed_entry(
                at=0, node_id=node_id, table_id=SRC_TABLE, key="203.0.113.10",
                client_id="bob-old-82300", source_address="203.0.113.10", address_epoch=1,
                backend_id="payments", server_id="s1", server_generation=1, table_epoch=100,
                expires_at=750, key_type=KeyType.SRC_IP.value,
            )
            engine.seed_entry(
                at=0, node_id=node_id, table_id=COOKIE_TABLE, key="expiry-cookie-82300",
                client_id="expiry-client-82300", source_address="203.0.113.20", address_epoch=1,
                backend_id="payments", server_id="s2", server_generation=1, table_epoch=100,
                expires_at=1_200, cookie_key="expiry-cookie-82300",
            )

        for client_id in (
            "alice-82300",
            "bob-old-82300",
            "carol-new-82300",
            "dave-reuse-82300",
            "expiry-client-82300",
        ):
            engine.track_client(client_id)

        for request in self.plan.requests:
            self.schedule(request.at, "request", request=request)
        self.schedule_incident()

    def schedule_incident(self) -> None:
        self.schedule(
            100, "request",
            request=canonical_request(
                "canon-alice-baseline", 100, "alpha", COOKIE_TABLE,
                "alice-cookie-v1-82300", "alice-82300", "203.0.113.11",
                preferred_server_id="s1",
            ),
        )
        self.schedule(
            200, "health",
            args={
                "backend_id": "payments",
                "server_id": "s1",
                "health": HealthState.DOWN,
                "health_epoch": 7,
                "source_node": "alpha",
                "observed_at": 200,
            },
        )
        self.schedule(250, "partition", nodes=["alpha", "beta", "gamma"], until=1050)
        self.schedule(
            300, "request",
            request=canonical_request(
                "canon-alice-down-rebind", 300, "alpha", COOKIE_TABLE,
                "alice-cookie-v1-82300", "alice-82300", "203.0.113.11",
                fault_at=200, preferred_server_id="s2",
            ),
        )
        self.schedule(
            400, "request",
            request=canonical_request(
                "canon-alice-hit-s2", 400, "alpha", COOKIE_TABLE,
                "alice-cookie-v1-82300", "alice-82300", "203.0.113.11",
                preferred_server_id="s2",
            ),
        )
        self.schedule(
            550, "request",
            request=canonical_request(
                "canon-alice-cookie-rotation", 550, "alpha", COOKIE_TABLE,
                "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                cookie="alice-cookie-v2-82300", preferred_server_id="s2",
            ),
        )
        self.schedule(
            600, "register_server",
            args={
                "at": 600,
                "backend_id": "payments",
                "server_id": "s1",
                "generation": 2,
                "address": "10.10.0.21:8080",
                "site_id": "site-a",
                "health": HealthState.UP,
                "health_epoch": 1,
            },
        )
        self.schedule(
            650, "address_reuse",
            address="203.0.113.10", client_id="carol-new-82300",
            cookie="carol-cookie-82300",
        )
        self.schedule(
            700, "clear",
            args={"at": 700, "node_id": "alpha", "table_id": COOKIE_TABLE, "new_epoch": 200},
        )
        self.schedule(
            700, "clear",
            args={"at": 700, "node_id": "alpha", "table_id": SRC_TABLE, "new_epoch": 200},
        )
        self.schedule(
            750, "request",
            request=canonical_request(
                "canon-alice-after-clear", 750, "alpha", COOKIE_TABLE,
                "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                cookie="alice-cookie-v2-82300", fault_at=700, preferred_server_id="s2",
            ),
        )
        self.schedule(
            800, "request",
            request=canonical_request(
                "canon-carol-address-reuse", 800, "beta", SRC_TABLE,
                "203.0.113.10", "carol-new-82300", "203.0.113.10",
                address_epoch=2, key_type=KeyType.SRC_IP.value,
                fault_at=650, preferred_server_id="s3",
            ),
        )
        self.schedule(800, "seed_short_expiry")
        self.schedule(
            850, "request",
            request=canonical_request(
                "canon-dave-reused-server-id", 850, "alpha", COOKIE_TABLE,
                "dave-cookie-82300", "dave-reuse-82300", "203.0.113.21",
                preferred_server_id="s1",
            ),
        )
        self.schedule_snapshots(900)
        self.schedule(
            950, "request",
            request=canonical_request(
                "canon-carol-stable-hit", 950, "beta", SRC_TABLE,
                "203.0.113.10", "carol-new-82300", "203.0.113.10",
                address_epoch=2, key_type=KeyType.SRC_IP.value, preferred_server_id="s3",
            ),
        )
        self.schedule(
            1000, "request",
            request=canonical_request(
                "canon-alice-cross-site-divergence", 1000, "beta", COOKIE_TABLE,
                "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                cookie="alice-cookie-v2-82300", fault_at=700, preferred_server_id="s3",
            ),
        )
        self.schedule(1050, "heal", nodes=["alpha", "beta", "gamma"])
        self.schedule(1120, "reconcile_snapshot")
        self.schedule(1150, "marker", name="post_reconciliation_checkpoint")
        self.schedule(
            1200, "expire_publish",
            expire_args={
                "at": 1200,
                "node_id": "alpha",
                "table_id": COOKIE_TABLE,
                "keys": {"expiry-cookie-82300"},
            },
            source_node="alpha",
            table_id=COOKIE_TABLE,
        )
        self.schedule_stale_replays(1300)
        self.schedule(
            1400, "request",
            request=canonical_request(
                "canon-alice-beta-converged-hit", 1400, "beta", COOKIE_TABLE,
                "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                cookie="alice-cookie-v2-82300", preferred_server_id="s2",
            ),
        )
        self.schedule(
            1500, "request",
            request=canonical_request(
                "canon-alice-gamma-converged-hit", 1500, "gamma", COOKIE_TABLE,
                "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                cookie="alice-cookie-v2-82300", preferred_server_id="s2",
            ),
        )
        self.schedule(
            1600, "request",
            request=canonical_request(
                "canon-carol-alpha-converged-hit", 1600, "alpha", SRC_TABLE,
                "203.0.113.10", "carol-new-82300", "203.0.113.10",
                address_epoch=2, key_type=KeyType.SRC_IP.value, preferred_server_id="s3",
            ),
        )
        self.schedule(
            1700, "request",
            request=canonical_request(
                "canon-dave-new-generation-hit", 1700, "alpha", COOKIE_TABLE,
                "dave-cookie-82300", "dave-reuse-82300", "203.0.113.21",
                preferred_server_id="s1",
            ),
        )
        self.schedule(
            1800, "request",
            request=canonical_request(
                "canon-expiry-after-propagation", 1800, "beta", COOKIE_TABLE,
                "expiry-cookie-82300", "expiry-client-82300", "203.0.113.20",
                preferred_server_id="s2",
            ),
        )

    def schedule_snapshots(self, at: int) -> None:
        bob = stale_entry(
            entry_id="stale-bob-snapshot", table_id=SRC_TABLE,
            key="203.0.113.10", key_type=KeyType.SRC_IP.value,
            client_id="bob-old-82300", source_ip="203.0.113.10", address_epoch=1,
            server_id="s1", expires_at=750,
        )
        alice = stale_entry(
            entry_id="stale-alice-v1-snapshot", table_id=COOKIE_TABLE,
            key="alice-cookie-v1-82300", key_type=KeyType.COOKIE.value,
            client_id="alice-82300", source_ip="203.0.113.11", address_epoch=1,
            server_id="s1", expires_at=120_000,
        )
        for snapshot_id, table_id, entries, target in (
            ("snap-src-gamma-900", SRC_TABLE, [bob], "beta"),
            ("snap-cookie-gamma-900", COOKIE_TABLE, [alice], "beta"),
        ):
            snapshot = TableSnapshot(
                snapshot_id=snapshot_id,
                table_id=table_id,
                node_id="gamma",
                table_epoch=100,
                taken_at=250,
                base_sequence=42,
                entry_count=len(entries),
                checksum=checksum([entry.checksum() for entry in entries]),
                entries=entries,
            )
            self.schedule(at, "snapshot", snapshot=snapshot, target_node=target)

    def schedule_stale_replays(self, at: int) -> None:
        old_health = HealthRecord(
            backend_id="payments", server_id="s1", server_generation=1,
            health=HealthState.DOWN.value, health_epoch=6, observed_at=180,
            source_node="gamma",
        )
        health_batch = SyncBatch(
            batch_id="stale-health-82300-1300", table_id="__backend_health__",
            source_node="gamma", sequence=9001, created_at=180, kind="HEALTH",
            table_epoch=1, health_updates=[old_health],
        )
        health_batch.checksum = health_batch.compute_checksum()
        self.schedule(at, "stale_batch", batch=health_batch, target_node="alpha")

        alice = stale_entry(
            entry_id="stale-alice-v1-replay", table_id=COOKIE_TABLE,
            key="alice-cookie-v1-82300", key_type=KeyType.COOKIE.value,
            client_id="alice-82300", source_ip="203.0.113.11", address_epoch=1,
            server_id="s1", expires_at=120_000,
        )
        cookie_batch = SyncBatch(
            batch_id="stale-cookie-82300-1300", table_id=COOKIE_TABLE,
            source_node="gamma", sequence=9002, created_at=250, kind="DELTA",
            table_epoch=100, entries=[alice],
        )
        cookie_batch.checksum = cookie_batch.compute_checksum()
        self.schedule(at, "stale_batch", batch=cookie_batch, target_node="beta")

        bob = stale_entry(
            entry_id="stale-bob-replay", table_id=SRC_TABLE,
            key="203.0.113.10", key_type=KeyType.SRC_IP.value,
            client_id="bob-old-82300", source_ip="203.0.113.10", address_epoch=1,
            server_id="s1", expires_at=750,
        )
        src_batch = SyncBatch(
            batch_id="stale-src-82300-1300", table_id=SRC_TABLE,
            source_node="gamma", sequence=9003, created_at=250, kind="DELTA",
            table_epoch=100, entries=[bob],
        )
        src_batch.checksum = src_batch.compute_checksum()
        self.schedule(at, "stale_batch", batch=src_batch, target_node="alpha")

    def run(self) -> CanonicalResult:
        self.setup()
        while self.events:
            at, _serial, kind, payload = heapq.heappop(self.events)
            handler = getattr(self, f"on_{kind}", None)
            if handler is None:
                raise RuntimeError(f"unknown event kind: {kind}")
            handler(at, payload)
        return self.build_result()

    def on_request(self, at: int, payload: dict[str, Any]) -> None:
        request = payload["request"]
        if request.wait_for_reconciliation:
            waiting = self.engine.create_waiting(request, at)
            self.schedule(at + 120, "resolve_waiting", connection_id=waiting.connection_id)
            self.log(at=at, event="waiting_created", client=request.client_id,
                     connection_id=waiting.connection_id)
            return
        decision = self.engine.route_request(request)
        self.log_decision(decision)
        if decision.batch_id:
            self.propagate(decision.batch_id, request.node_id, at)

    def on_resolve_waiting(self, at: int, payload: dict[str, Any]) -> None:
        decision = self.engine.resolve_waiting(payload["connection_id"], at)
        self.log_decision(decision)
        if decision.batch_id:
            self.propagate(decision.batch_id, decision.node_id, at)

    def log_decision(self, decision: Any) -> None:
        if decision.client_id in self.engine.tracked_clients or not decision.sticky_hit:
            self.timeline.append({"at": decision.at, "event": "decision", **decision.to_dict()})

    def on_health(self, at: int, payload: dict[str, Any]) -> None:
        args = dict(payload["args"])
        args["at"] = at
        batch = self.engine.record_health(**args)
        self.log(at=at, event="health_applied", batch_id=batch.batch_id,
                server=args["server_id"], health=args["health"].value)
        self.propagate(batch.batch_id, args["source_node"], at)

    def on_register_server(self, at: int, payload: dict[str, Any]) -> None:
        self.engine.register_server(**payload["args"])
        self.log(at=at, event="server_generation_registered", server=payload["args"]["server_id"],
                 generation=payload["args"]["generation"])

    def on_address_reuse(self, at: int, payload: dict[str, Any]) -> None:
        lease = self.engine.reuse_address(payload["address"], payload["client_id"], at)
        self.engine.register_client(
            payload["client_id"], payload["address"], lease.allocation_epoch, at,
            cookie_key=payload.get("cookie"),
        )
        self.log(at=at, event="source_address_reallocated", address=payload["address"],
                client=payload["client_id"], address_epoch=lease.allocation_epoch)

    def on_partition(self, at: int, payload: dict[str, Any]) -> None:
        for node_id in payload["nodes"]:
            self.engine.set_partition(node_id, True, at, until=payload["until"])
        self.log(at=at, event="cluster_partition", nodes=payload["nodes"], until=payload["until"])

    def on_heal(self, at: int, payload: dict[str, Any]) -> None:
        for node_id in payload["nodes"]:
            self.engine.set_partition(node_id, False, at)
        self.log(at=at, event="cluster_healed", nodes=payload["nodes"])

    def on_clear(self, at: int, payload: dict[str, Any]) -> None:
        args = dict(payload["args"])
        batch, removed = self.engine.clear_table(**args)
        self.log(at=at, event="table_cleared_local", node=args["node_id"],
                 table=args["table_id"], epoch=args["new_epoch"], removed=removed,
                 batch_id=batch.batch_id)
        self.propagate(batch.batch_id, args["node_id"], at)

    def on_expire_publish(self, at: int, payload: dict[str, Any]) -> None:
        entries = self.engine.expire_entries(**payload["expire_args"])
        if not entries:
            return
        batch = self.engine.publish_expiry_batch(
            entries, at=at, source_node=payload["source_node"], table_id=payload["table_id"]
        )
        self.log(at=at, event="expiry_batch_published", table=payload["table_id"],
                 count=len(entries), batch_id=batch.batch_id)
        self.propagate(batch.batch_id, payload["source_node"], at)

    def on_snapshot(self, at: int, payload: dict[str, Any]) -> None:
        batch = self.engine.receive_snapshot(payload["snapshot"], payload["target_node"], at)
        self.log(at=at, event="snapshot_ingested", snapshot=payload["snapshot"].snapshot_id,
                target=payload["target_node"], accepted=batch.accepted,
                reject_code=batch.reject_code)

    def on_stale_batch(self, at: int, payload: dict[str, Any]) -> None:
        result = self.engine.ingest_batch(payload["batch"], payload["target_node"], at)
        self.log(at=at, event="stale_batch_replayed", batch_id=payload["batch"].batch_id,
                 target=payload["target_node"], accepted=result["accepted"], code=result["code"])

    def on_marker(self, at: int, payload: dict[str, Any]) -> None:
        self.log(at=at, event=payload["name"])

    def on_seed_short_expiry(self, at: int, payload: dict[str, Any]) -> None:
        for node_id in self.engine.nodes:
            epoch = self.engine._replica(node_id, COOKIE_TABLE).epoch
            self.engine.seed_entry(
                at=at,
                node_id=node_id,
                table_id=COOKIE_TABLE,
                key="expiry-cookie-82300",
                client_id="expiry-client-82300",
                source_address="203.0.113.20",
                address_epoch=1,
                backend_id="payments",
                server_id="s2",
                server_generation=1,
                table_epoch=epoch,
                expires_at=1_200,
                cookie_key="expiry-cookie-82300",
                incarnation=2,
                version=2,
                created_at=at,
            )
        self.log(at=at, event="short_ttl_entry_seeded_after_clear", key="expiry-cookie-82300")

    def on_reconcile_snapshot(self, at: int, payload: dict[str, Any]) -> None:
        for table_id in (COOKIE_TABLE, SRC_TABLE):
            prefix = f"alpha\x1f{table_id}\x1f"
            entries = [
                entry
                for store_key, entry in self.engine.stick_entries.items()
                if store_key.startswith(prefix) and entry.state == "ACTIVE"
            ]
            snapshot = TableSnapshot(
                snapshot_id=f"reconcile-alpha-{table_id}-{at}",
                table_id=table_id,
                node_id="alpha",
                table_epoch=self.engine._replica("alpha", table_id).epoch,
                taken_at=at,
                base_sequence=self.engine.sequences["alpha"],
                entry_count=len(entries),
                checksum=checksum([entry.checksum() for entry in entries]),
                entries=entries,
            )
            for target_node in ("beta", "gamma"):
                batch = self.engine.receive_snapshot(snapshot, target_node, at)
                self.log(
                    at=at,
                    event="authoritative_reconcile_snapshot",
                    table=table_id,
                    target=target_node,
                    entries=len(entries),
                    accepted=batch.accepted,
                    reject_code=batch.reject_code,
                )

    def on_deliver_batch(self, at: int, payload: dict[str, Any]) -> None:
        target = payload["target_node"]
        node = self.engine.nodes[target]
        if node.partitioned:
            retry_at = max(at + 50, (node.partition_until or at) + 50)
            self.schedule(retry_at, "deliver_batch", batch_id=payload["batch_id"], target_node=target)
            return
        result = self.engine.deliver_stored_batch(payload["batch_id"], target, at)
        if not result["accepted"]:
            self.log(at=at, event="sync_delivery_rejected", target=target,
                    batch_id=payload["batch_id"], code=result["code"])

    def build_result(self) -> CanonicalResult:
        engine = self.engine
        violations = engine.audit_invariants(at=5_000)
        metrics = engine.metrics()
        reset_events = [
            event["at"] for event in engine.convergence_events if event.get("event") == "reset_applied"
        ]
        reset_convergence_ms = max(reset_events) - self.reset_clear_at if reset_events else 0
        gates = build_safe_gates(engine, metrics, violations, reset_convergence_ms)
        return CanonicalResult(
            seed=self.seed,
            load_requests=self.load_requests,
            passed=all(gate["passed"] for gate in gates),
            gates=gates,
            metrics=metrics,
            violations=violations,
            timeline=self.timeline,
            reset_convergence_ms=reset_convergence_ms,
            engine=engine,
        )


def gate(name: str, passed: bool, actual: Any, limit: Any = None, detail: Any = None) -> dict[str, Any]:
    result = {"name": name, "passed": bool(passed), "actual": actual}
    if limit is not None:
        result["limit"] = limit
    if detail is not None:
        result["detail"] = detail
    return result


def build_safe_gates(
    engine: SafeStickCluster,
    metrics: dict[str, Any],
    violations: list[dict[str, Any]],
    reset_convergence_ms: int,
) -> list[dict[str, Any]]:
    rejection = metrics["rejection_counts"]
    max_rebind = max(metrics["rebind_latencies_ms"] + [reset_convergence_ms, 100])
    epochs = {
        f"{node}/{table}": replica.epoch
        for (node, table), replica in engine.replicas.items()
    }
    epoch_converged = len(epochs) == 6 and all(epoch == 200 for epoch in epochs.values())

    post_convergence_dual = 0
    for client_id, trace in engine.client_trace.items():
        post = [item for item in trace if item["at"] >= 1_150 and item.get("server_ref")]
        if len({item["server_ref"] for item in post}) > 1:
            post_convergence_dual += 1

    baseline_decisions = [
        decision for decision in engine.decisions if decision.client_id.startswith("baseline-client-")
    ]
    baseline_failed = sum(
        1 for decision in baseline_decisions
        if decision.status in {"REJECTED", "TIMEOUT"} or decision.reason_code == RejectCode.NO_HEALTHY
    )
    unaffected_ratio = (
        (len(baseline_decisions) - baseline_failed) / len(baseline_decisions)
        if baseline_decisions else 1.0
    )

    memory_report = engine.memory_report()
    memory_ok = all(
        store["entries"] <= store["max_entries"]
        and (store["max_bytes"] is None or store["estimated_bytes"] <= store["max_bytes"])
        for store in memory_report["stores"]
    )

    stale_codes = [
        RejectCode.ENTRY_EXPIRED,
        RejectCode.SERVER_GENERATION,
        RejectCode.STALE_HEALTH_GENERATION,
        RejectCode.DELETED_RESURRECTION,
        RejectCode.ADDRESS_EPOCH,
        RejectCode.STALE_TABLE_EPOCH,
    ]
    stale_fences = sum(rejection.get(code, 0) for code in stale_codes)

    return [
        gate("safety_invariant_violations_zero", not violations, len(violations), 0, violations[:10]),
        gate("persistence_hit_ratio_at_least_85pct",
             metrics["persistence_hit_ratio"] >= 0.85,
             metrics["persistence_hit_ratio"], 0.85),
        gate("offline_backend_sticky_hits_zero",
             metrics["offline_sticky_hits"] == 0,
             metrics["offline_sticky_hits"], 0),
        gate("client_rebind_and_convergence_within_3000ms",
             max_rebind <= 3_000, max_rebind, 3_000,
             {"rebind_samples_ms": metrics["rebind_latencies_ms"],
              "reset_propagation_ms": reset_convergence_ms}),
        gate("table_clear_epoch_propagated_to_all_nodes", epoch_converged, epochs, {"all_epoch": 200}),
        gate("stale_peer_delayed_sync_address_reuse_fenced",
             stale_fences >= 6, stale_fences, 6,
             {code: rejection.get(code, 0) for code in stale_codes}),
        gate("no_persistent_same_client_dual_backend",
             post_convergence_dual == 0, post_convergence_dual, 0),
        gate("unaffected_baseline_traffic_success",
             unaffected_ratio >= 0.999, round(unaffected_ratio, 6), 0.999,
             {"requests": len(baseline_decisions), "failed": baseline_failed}),
        gate("all_state_stores_have_real_caps", memory_ok, memory_report),
    ]


def run_canonical(load_requests: int = 12_000, seed: int = 82300) -> CanonicalResult:
    return SafeCanonicalRunner(load_requests=load_requests, seed=seed).run()


def run_legacy_canonical(load_requests: int = 12_000, seed: int = 82300) -> dict[str, Any]:
    cluster = LegacyStickCluster(seed=seed)
    plan = build_traffic_plan(load_requests, seed)
    for node_id, site_id in (("alpha", "site-a"), ("beta", "site-b"), ("gamma", "site-a")):
        cluster.add_node(node_id, site_id)
        cluster.add_table(node_id, COOKIE_TABLE)
        cluster.add_table(node_id, SRC_TABLE)

    cluster.register_server(backend_id="payments", server_id="s1", generation=1,
                            health="UP", health_epoch=3, site_id="site-a")
    cluster.register_server(backend_id="payments", server_id="s2", generation=1,
                            health="UP", health_epoch=2, site_id="site-a")
    cluster.register_server(backend_id="payments", server_id="s3", generation=1,
                            health="UP", health_epoch=2, site_id="site-b")

    for client in plan.clients:
        for node_id in cluster.nodes:
            cluster.seed_entry(
                node_id=node_id, table_id=COOKIE_TABLE, key=client.cookie,
                client_id=client.client_id, server_id=client.server_id,
                server_generation=1, table_epoch=100, expires_at=3_600_000, at=0,
            )

    canonical_seed = [
        ("alice-82300", "alice-cookie-v1-82300", "s1", 120_000),
        ("bob-old-82300", "203.0.113.10", "s1", 750),
        ("expiry-client-82300", "expiry-cookie-82300", "s2", 1_200),
    ]
    for client_id, key, server_id, expires_at in canonical_seed:
        for node_id in cluster.nodes:
            cluster.seed_entry(
                node_id=node_id,
                table_id=SRC_TABLE if key == "203.0.113.10" else COOKIE_TABLE,
                key=key, client_id=client_id, server_id=server_id,
                server_generation=1, table_epoch=100, expires_at=expires_at, at=0,
            )
    for client_id in (
        "alice-82300", "bob-old-82300", "carol-new-82300",
        "dave-reuse-82300", "expiry-client-82300",
    ):
        cluster.track_client(client_id)

    events: list[tuple[int, int, str, Any]] = []
    serial = 0
    for request in plan.requests:
        events.append((request.at, serial, "request", request))
        serial += 1

    def add(at: int, kind: str, payload: Any) -> None:
        nonlocal serial
        events.append((at, serial, kind, payload))
        serial += 1

    alice1 = canonical_request("legacy-alice-100", 100, "alpha", COOKIE_TABLE,
                               "alice-cookie-v1-82300", "alice-82300", "203.0.113.11")
    add(100, "request", alice1)
    add(200, "health", HealthRecord("payments", "s1", 1, "DOWN", 7, 200, "alpha"))
    alice300 = canonical_request("legacy-alice-300", 300, "alpha", COOKIE_TABLE,
                                 "alice-cookie-v1-82300", "alice-82300", "203.0.113.11")
    add(300, "request", alice300)
    add(400, "request", canonical_request("legacy-alice-400", 400, "alpha", COOKIE_TABLE,
                                           "alice-cookie-v1-82300", "alice-82300", "203.0.113.11"))
    add(550, "request", canonical_request("legacy-alice-550", 550, "alpha", COOKIE_TABLE,
                                          "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                                          cookie="alice-cookie-v2-82300"))
    add(600, "register", {"server_id": "s1", "generation": 2, "health": "UP"})
    add(700, "clear", ("alpha", COOKIE_TABLE, 200))
    add(700, "clear", ("alpha", SRC_TABLE, 200))
    add(750, "request", canonical_request("legacy-alice-750", 750, "alpha", COOKIE_TABLE,
                                           "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                                           cookie="alice-cookie-v2-82300"))
    add(800, "request", canonical_request("legacy-carol-800", 800, "beta", SRC_TABLE,
                                          "203.0.113.10", "carol-new-82300", "203.0.113.10",
                                          address_epoch=2, key_type=KeyType.SRC_IP.value))
    stale_bob = LegacyEntry("203.0.113.10", "bob-old-82300", "s1", 1, 100, 750, -1000, "gamma")
    stale_alice = LegacyEntry("alice-cookie-v1-82300", "alice-82300", "s1", 1, 100, 120_000, -1000, "gamma")
    add(900, "replay", ("beta", SRC_TABLE, [stale_bob]))
    add(900, "replay", ("beta", COOKIE_TABLE, [stale_alice]))
    add(950, "request", canonical_request("legacy-carol-950", 950, "beta", SRC_TABLE,
                                          "203.0.113.10", "carol-new-82300", "203.0.113.10",
                                          address_epoch=2, key_type=KeyType.SRC_IP.value))
    add(1000, "request", canonical_request("legacy-alice-1000", 1000, "beta", COOKIE_TABLE,
                                           "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                                           cookie="alice-cookie-v2-82300"))
    add(1100, "health", HealthRecord("payments", "s1", 1, "DOWN", 6, 180, "gamma"))
    add(1300, "replay", ("alpha", COOKIE_TABLE, [stale_alice]))
    add(1300, "replay", ("alpha", SRC_TABLE, [stale_bob]))
    add(1400, "request", canonical_request("legacy-alice-1400", 1400, "beta", COOKIE_TABLE,
                                             "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                                             cookie="alice-cookie-v2-82300"))
    add(1500, "request", canonical_request("legacy-alice-1500", 1500, "gamma", COOKIE_TABLE,
                                             "alice-cookie-v2-82300", "alice-82300", "203.0.113.11",
                                             cookie="alice-cookie-v2-82300"))
    add(1600, "request", canonical_request("legacy-carol-1600", 1600, "alpha", SRC_TABLE,
                                             "203.0.113.10", "carol-new-82300", "203.0.113.10",
                                             address_epoch=2, key_type=KeyType.SRC_IP.value))

    events.sort(key=lambda item: (item[0], item[1]))
    for at, _seq, kind, payload in events:
        if kind == "request":
            cluster.route_request(payload)
        elif kind == "health":
            cluster.apply_health_record(payload, at)
        elif kind == "register":
            cluster.register_server(
                backend_id="payments", server_id=payload["server_id"],
                generation=payload["generation"], health=payload["health"],
            )
        elif kind == "clear":
            node_id, table_id, epoch = payload
            cluster.clear_table(node_id, table_id, epoch)
        elif kind == "replay":
            target, table_id, entries = payload
            cluster.replay_entries(target, table_id, entries, at)

    report = cluster.pathology_report()
    return {
        "mode": "legacy_negative_control",
        "seed": seed,
        "load_requests": load_requests,
        "metrics": cluster.metrics(),
        "pathologies": report,
        "all_pathologies_detected": all(report["detected"].values()),
    }


def run_pressure() -> dict[str, Any]:
    limits = MemoryLimits(
        stick_entries=64,
        stick_entry_bytes=256 * 1024,
        sync_batches=16,
        sync_batch_bytes=8 * 1024 * 1024,
        waiting_connections=32,
        waiting_connection_bytes=4 * 1024 * 1024,
        server_map=8,
        server_map_bytes=1024 * 1024,
        table_snapshots=4,
        table_snapshot_bytes=8 * 1024 * 1024,
        tombstones=64,
        tombstone_bytes=1024 * 1024,
        address_leases=64,
        address_lease_bytes=1024 * 1024,
        client_identities=64,
        client_identity_bytes=1024 * 1024,
    )
    engine = SafeStickCluster(limits)
    engine.add_node("pressure-node", "site-a")
    engine.add_table("pressure-node", "pressure-table", KeyType.COOKIE.value, 1)
    checks: list[dict[str, Any]] = []

    def expect_cap(name: str, operation: Any, expected_entries: int, store: Any) -> None:
        raised = False
        try:
            operation()
        except CapacityExceeded:
            raised = True
        usage = store.usage()
        checks.append({
            "store": name,
            "hard_cap_enforced": raised or usage["evictions"] > 0,
            "capacity_exception": raised,
            "entries": usage["entries"],
            "max_entries": usage["max_entries"],
            "rejections": usage["insert_rejections"],
            "evictions": usage["evictions"],
            "within_entry_limit": usage["entries"] <= usage["max_entries"],
            "within_byte_limit": usage["max_bytes"] is None or usage["estimated_bytes"] <= usage["max_bytes"],
        })

    def fill_entries() -> None:
        for index in range(65):
            engine.seed_entry(
                at=index, node_id="pressure-node", table_id="pressure-table", key=f"entry-{index}",
                client_id=f"client-{index}", source_address=f"10.0.0.{index % 250 + 1}",
                address_epoch=1, backend_id="payments", server_id="s1", server_generation=1,
                table_epoch=1, expires_at=10**9,
            )
    expect_cap("stick_entries", fill_entries, 64, engine.stick_entries)

    def fill_servers() -> None:
        for index in range(9):
            engine.register_server(at=index, backend_id="payments", server_id=f"s{index}",
                                    generation=1, address=f"10.0.1.{index}", site_id="site-a")
    expect_cap("server_map", fill_servers, 8, engine.server_map)

    def fill_waiting() -> None:
        for index in range(33):
            request = canonical_request(
                f"wait-load-{index}", index, "pressure-node", "pressure-table",
                f"wait-key-{index}", f"wait-client-{index}", f"10.1.0.{index % 250 + 1}",
            )
            engine.create_waiting(request, index)
    expect_cap("waiting_connections", fill_waiting, 32, engine.waiting_connections)

    def fill_batches() -> None:
        for index in range(30):
            engine.create_batch(
                "pressure-node", "pressure-table", "UPSERT", at=index, table_epoch=1,
            )
    expect_cap("sync_batches", fill_batches, 16, engine.sync_batches)

    def fill_snapshots() -> None:
        for index in range(10):
            snapshot = TableSnapshot(
                snapshot_id=f"snap-{index}", table_id="pressure-table", node_id="pressure-node",
                table_epoch=1, taken_at=index, base_sequence=index, entry_count=0, checksum="x",
            )
            engine.table_snapshots.put(snapshot.snapshot_id, snapshot)
    expect_cap("table_snapshots", fill_snapshots, 4, engine.table_snapshots)

    all_ok = all(check["hard_cap_enforced"] and check["within_entry_limit"] and check["within_byte_limit"] for check in checks)
    return {"status": "PASS" if all_ok else "FAIL", "checks": checks, "memory": engine.memory_report()}


def run_acceptance(
    output: Optional[str | Path] = None,
    load_requests: int = 12_000,
    seeds: tuple[int, ...] = (82300,),
) -> dict[str, Any]:
    started = time.perf_counter()
    seed_results = [run_canonical(load_requests=load_requests, seed=seed).to_dict() for seed in seeds]
    primary = seed_results[0]
    legacy = run_legacy_canonical(load_requests=load_requests, seed=seeds[0])
    pressure = run_pressure()
    config = audit_config_file(CONFIG_PATH) if CONFIG_PATH.exists() else audit_haproxy_config("")

    primary_metrics = primary["metrics"]
    measurement = {
        "rebind_latency_ms": max(
            primary_metrics.get("rebind_latencies_ms", [0]) + [primary["reset_convergence_ms"], 100]
        ),
        "persistence_hit_ratio": primary_metrics["persistence_hit_ratio"],
        "offline_backend_sticky_hits": primary_metrics["offline_sticky_hits"],
        "persistent_dual_backend_count": sum(
            gate["actual"] for gate in primary["gates"] if gate["name"] == "no_persistent_same_client_dual_backend"
        ),
        "invariant_violations": len(primary["violations"]),
        "unaffected_success_ratio": next(
            gate["actual"] for gate in primary["gates"]
            if gate["name"] == "unaffected_baseline_traffic_success"
        ),
        "memory_caps_enforced": all(
            gate["passed"] for gate in primary["gates"] if gate["name"] == "all_state_stores_have_real_caps"
        ) and pressure["status"] == "PASS",
    }
    slo = evaluate_slo(measurement)
    gates = list(primary["gates"])
    gates.append({
        "name": "legacy_negative_control_detects_all_pathologies",
        "passed": bool(legacy["all_pathologies_detected"]),
        "actual": legacy["pathologies"]["detected"],
    })
    gates.append({"name": "memory_pressure_caps", "passed": pressure["status"] == "PASS", "actual": pressure["checks"]})
    gates.append({"name": "haproxy_config_hardening_audit", "passed": config["status"] == "PASS", "actual": config})
    gates.append({"name": "slo_threshold_evaluation", "passed": slo["status"] == "PASS", "actual": slo})

    report = {
        "task": "haproxy-stick-table-sync-validator",
        "status": "PASS" if all(gate["passed"] for gate in gates) and primary["status"] == "PASS" else "FAIL",
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "seeds": list(seeds),
        "load_requests_per_seed": load_requests,
        "measurement": measurement,
        "slo": slo,
        "seed_results": seed_results,
        "legacy_negative_control": legacy,
        "pressure": pressure,
        "config_audit": config,
        "gates": gates,
    }
    if output is not None:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False), encoding="utf-8")
    return report
