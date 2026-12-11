from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from .models import Decision, HealthRecord, Request


@dataclass
class LegacyEntry:
    key: str
    client_id: str
    server_id: str
    server_generation: int = 1
    table_epoch: int = 100
    expires_at: int = 10**12
    created_at: int = 0
    origin_node: str = ""


@dataclass
class LegacyServer:
    backend_id: str
    server_id: str
    generation: int
    health: str = "UP"
    health_epoch: int = 1
    site_id: str = "site-a"

    @property
    def ref(self) -> str:
        return f"{self.backend_id}/{self.server_id}"


class LegacyStickCluster:
    """Naive last-write-wins stick table used as a negative oracle."""

    def __init__(self, seed: int = 82300) -> None:
        self.seed = seed
        self.nodes: dict[str, str] = {}
        self.tables: dict[tuple[str, str], dict[str, LegacyEntry]] = defaultdict(dict)
        self.servers: dict[str, LegacyServer] = {}
        self.epochs: dict[tuple[str, str], int] = defaultdict(lambda: 100)
        self.deleted_keys: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.round_robin: Counter[str] = Counter()
        self.counters: Counter[str] = Counter()
        self.pathologies: Counter[str] = Counter()
        self.decisions: list[Decision] = []
        self.client_trace: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.tracked_clients: set[str] = set()

    def add_node(self, node_id: str, site_id: str) -> None:
        self.nodes[node_id] = site_id

    def add_table(self, node_id: str, table_id: str) -> None:
        self.tables[(node_id, table_id)] = {}
        self.epochs[(node_id, table_id)] = 100

    def register_server(
        self,
        *,
        backend_id: str,
        server_id: str,
        generation: int,
        health: str = "UP",
        health_epoch: int = 1,
        site_id: str = "site-a",
    ) -> LegacyServer:
        server = LegacyServer(
            backend_id=backend_id,
            server_id=server_id,
            generation=generation,
            health=health,
            health_epoch=health_epoch,
            site_id=site_id,
        )
        self.servers[server.ref] = server
        return server

    def seed_entry(
        self,
        *,
        node_id: str,
        table_id: str,
        key: str,
        client_id: str,
        server_id: str,
        server_generation: int = 1,
        table_epoch: int = 100,
        expires_at: int = 10**12,
        at: int = 0,
    ) -> LegacyEntry:
        entry = LegacyEntry(
            key=key,
            client_id=client_id,
            server_id=server_id,
            server_generation=server_generation,
            table_epoch=table_epoch,
            expires_at=expires_at,
            created_at=at - 1000,
            origin_node=node_id,
        )
        self.tables[(node_id, table_id)][key] = entry
        return entry

    def apply_health_record(self, record: HealthRecord, at: int) -> None:
        server = self.servers.get(record.server_ref)
        if server is None:
            server = LegacyServer(
                backend_id=record.backend_id,
                server_id=record.server_id,
                generation=record.server_generation,
            )
            self.servers[server.ref] = server
        if record.server_generation < server.generation:
            self.pathologies["delayed_health_generation_overwrite"] += 1
        server.generation = record.server_generation
        server.health = record.health
        server.health_epoch = record.health_epoch
        self.counters["health_updates"] += 1

    def clear_table(self, node_id: str, table_id: str, new_epoch: int) -> None:
        key = (node_id, table_id)
        self.deleted_keys[key].update(self.tables[key].keys())
        self.tables[key].clear()
        self.epochs[key] = new_epoch
        self.pathologies["local_clear_without_cluster_propagation"] += 1

    def replay_entries(
        self,
        target_node: str,
        table_id: str,
        entries: list[LegacyEntry],
        at: int,
    ) -> None:
        table_key = (target_node, table_id)
        for entry in entries:
            if entry.expires_at <= at:
                self.pathologies["expired_entries_reinjected"] += 1
            if entry.key in self.deleted_keys[table_key]:
                self.pathologies["deleted_entries_resurrected"] += 1
            existing = self.tables[table_key].get(entry.key)
            if existing is not None and existing.client_id != entry.client_id:
                self.pathologies["persistence_key_client_overwrite"] += 1
            self.tables[table_key][entry.key] = entry
            self.counters["replayed_entries"] += 1

    def track_client(self, client_id: str) -> None:
        self.tracked_clients.add(client_id)

    def route_request(self, request: Request) -> Decision:
        self.counters["requests_total"] += 1
        if request.key:
            self.counters["persistence_requests"] += 1
        table = self.tables[(request.node_id, request.table_id)]
        entry = table.get(request.key)
        decision = Decision(
            request_id=request.request_id,
            at=request.at,
            node_id=request.node_id,
            table_id=request.table_id,
            key=request.key,
            client_id=request.client_id,
            status="",
            sticky_hit=False,
        )

        if entry is not None:
            server = self.servers.get(f"{request.backend_id}/{entry.server_id}")
            decision.status = "HIT"
            decision.sticky_hit = True
            decision.backend_id = request.backend_id
            decision.server_id = entry.server_id
            decision.server_generation = entry.server_generation
            decision.table_epoch = entry.table_epoch
            decision.reason_code = "LEGACY_RAW_STICK_LOOKUP"
            self.counters["sticky_hits"] += 1
            if server is not None and server.health != "UP":
                self.counters["offline_sticky_hits"] += 1
                self.pathologies["offline_backend_sticky_hits"] += 1
            if request.client_id != entry.client_id:
                self.pathologies["cross_client_persistence_inheritance"] += 1
                if request.key_type == "src_ip":
                    self.pathologies["source_address_reuse_inheritance"] += 1
            self._record_trace(request, decision)
            self.decisions.append(decision)
            return decision

        candidates = sorted(self.servers.values(), key=lambda item: item.ref)
        if not candidates:
            decision.status = "REJECTED"
            decision.reason_code = "NO_SERVER"
            self.decisions.append(decision)
            return decision
        index = self.round_robin[request.table_id] % len(candidates)
        self.round_robin[request.table_id] += 1
        server = candidates[index]
        table[request.key] = LegacyEntry(
            key=request.key,
            client_id=request.client_id,
            server_id=server.server_id,
            server_generation=server.generation,
            table_epoch=self.epochs[(request.node_id, request.table_id)],
            expires_at=request.at + 30 * 60 * 1000,
            created_at=request.at,
            origin_node=request.node_id,
        )
        decision.status = "MISS_REBIND"
        decision.backend_id = server.backend_id
        decision.server_id = server.server_id
        decision.server_generation = server.generation
        decision.table_epoch = self.epochs[(request.node_id, request.table_id)]
        decision.reason_code = "LEGACY_ROUND_ROBIN"
        self.counters["rebinds"] += 1
        if server.health != "UP":
            self.counters["failed_selections_to_unhealthy"] += 1
        self._record_trace(request, decision)
        self.decisions.append(decision)
        return decision

    def _record_trace(self, request: Request, decision: Decision) -> None:
        if request.client_id not in self.tracked_clients:
            return
        ref = f"{decision.backend_id}/{decision.server_id}#gen{decision.server_generation}"
        self.client_trace[request.client_id].append(
            {
                "at": request.at,
                "node": request.node_id,
                "status": decision.status,
                "server_ref": ref,
                "reason": decision.reason_code,
            }
        )

    def pathology_report(self) -> dict[str, Any]:
        dual_clients: set[str] = set()
        oscillations = 0
        for client_id, trace in self.client_trace.items():
            servers = [item["server_ref"] for item in trace if item["server_ref"].startswith("payments/")]
            distinct = set(servers)
            if len(distinct) > 1:
                dual_clients.add(client_id)
            oscillations += sum(
                1 for previous, current in zip(servers, servers[1:]) if previous != current
            )
        epoch_groups: dict[str, set[int]] = defaultdict(set)
        for (node_id, table_id), epoch in self.epochs.items():
            epoch_groups[table_id].add(epoch)
        return {
            **dict(self.pathologies),
            "offline_sticky_hits_total": int(self.counters["offline_sticky_hits"]),
            "dual_backend_clients": sorted(dual_clients),
            "dual_backend_client_count": len(dual_clients),
            "binding_oscillations": oscillations,
            "table_epoch_divergence": {
                table_id: sorted(epochs) for table_id, epochs in epoch_groups.items() if len(epochs) > 1
            },
            "decisions": len(self.decisions),
            "detected": {
                "expired_resurrection": self.pathologies["expired_entries_reinjected"] > 0,
                "deleted_resurrection": self.pathologies["deleted_entries_resurrected"] > 0,
                "address_reuse": self.pathologies["source_address_reuse_inheritance"] > 0,
                "health_overwrite": self.pathologies["delayed_health_generation_overwrite"] > 0,
                "offline_sticky": self.counters["offline_sticky_hits"] > 0,
                "dual_backend": len(dual_clients) > 0,
                "epoch_divergence": bool(
                    any(len(epochs) > 1 for epochs in epoch_groups.values())
                ),
            },
        }

    def metrics(self) -> dict[str, Any]:
        persistence = int(self.counters["persistence_requests"])
        hits = int(self.counters["sticky_hits"])
        return {
            "requests_total": int(self.counters["requests_total"]),
            "persistence_requests": persistence,
            "sticky_hits": hits,
            "persistence_hit_ratio": round(hits / persistence, 6) if persistence else 1.0,
            "offline_sticky_hits": int(self.counters["offline_sticky_hits"]),
            "rebinds": int(self.counters["rebinds"]),
        }
