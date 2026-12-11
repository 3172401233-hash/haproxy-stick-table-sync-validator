from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class SloThresholds:
    max_rebind_latency_ms: int = 3_000
    min_persistence_hit_ratio: float = 0.85
    max_offline_sticky_hits: int = 0
    max_persistent_dual_backends: int = 0
    max_invariant_violations: int = 0
    min_unaffected_success_ratio: float = 0.999


def _number(measurement: dict[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in measurement and measurement[name] is not None:
            return measurement[name]
    nested = measurement.get("slo")
    if isinstance(nested, dict):
        for name in names:
            if name in nested and nested[name] is not None:
                return nested[name]
    return default


def evaluate_slo(
    measurement: dict[str, Any],
    thresholds: Optional[SloThresholds] = None,
) -> dict[str, Any]:
    thresholds = thresholds or SloThresholds()
    rebind = float(_number(measurement, "rebind_latency_ms", "max_rebind_latency_ms", default=0))
    hit_ratio = float(
        _number(
            measurement,
            "persistence_hit_ratio",
            "stick_hit_ratio",
            "hit_ratio",
            default=0.0,
        )
    )
    offline_hits = int(
        _number(
            measurement,
            "offline_backend_sticky_hits",
            "offline_sticky_hits",
            default=0,
        )
    )
    dual = int(
        _number(
            measurement,
            "persistent_dual_backend_count",
            "dual_backend_violations",
            "persistent_dual_backends",
            default=0,
        )
    )
    violations = int(
        _number(
            measurement,
            "invariant_violations",
            "safety_invariant_violations",
            default=0,
        )
    )
    unaffected_ratio = float(
        _number(
            measurement,
            "unaffected_success_ratio",
            "unaffected_backend_success_ratio",
            default=1.0,
        )
    )
    memory_caps = bool(
        _number(
            measurement,
            "memory_caps_enforced",
            "all_memory_caps_enforced",
            default=True,
        )
    )

    gates = [
        {
            "name": "client_rebind_within_3s",
            "passed": rebind <= thresholds.max_rebind_latency_ms,
            "actual_ms": rebind,
            "limit_ms": thresholds.max_rebind_latency_ms,
        },
        {
            "name": "persistence_hit_ratio_at_least_85pct",
            "passed": hit_ratio >= thresholds.min_persistence_hit_ratio,
            "actual_ratio": round(hit_ratio, 6),
            "minimum_ratio": thresholds.min_persistence_hit_ratio,
        },
        {
            "name": "offline_backend_sticky_hits_zero",
            "passed": offline_hits <= thresholds.max_offline_sticky_hits,
            "actual": offline_hits,
            "limit": thresholds.max_offline_sticky_hits,
        },
        {
            "name": "no_persistent_dual_backend",
            "passed": dual <= thresholds.max_persistent_dual_backends,
            "actual": dual,
            "limit": thresholds.max_persistent_dual_backends,
        },
        {
            "name": "safety_invariants_clean",
            "passed": violations <= thresholds.max_invariant_violations,
            "actual": violations,
            "limit": thresholds.max_invariant_violations,
        },
        {
            "name": "unaffected_backend_traffic",
            "passed": unaffected_ratio >= thresholds.min_unaffected_success_ratio,
            "actual_ratio": round(unaffected_ratio, 6),
            "minimum_ratio": thresholds.min_unaffected_success_ratio,
        },
        {
            "name": "real_memory_caps",
            "passed": memory_caps,
            "actual": memory_caps,
            "required": True,
        },
    ]
    return {
        "status": "PASS" if all(gate["passed"] for gate in gates) else "FAIL",
        "thresholds": {
            "max_rebind_latency_ms": thresholds.max_rebind_latency_ms,
            "min_persistence_hit_ratio": thresholds.min_persistence_hit_ratio,
            "max_offline_sticky_hits": thresholds.max_offline_sticky_hits,
            "max_persistent_dual_backends": thresholds.max_persistent_dual_backends,
            "max_invariant_violations": thresholds.max_invariant_violations,
            "min_unaffected_success_ratio": thresholds.min_unaffected_success_ratio,
        },
        "gates": gates,
    }
