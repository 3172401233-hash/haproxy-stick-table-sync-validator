"""Deterministic HAProxy stick-table synchronization validator."""

from .bounded import BoundedMap, BoundedQueue, CapacityExceeded, MemoryLimits
from .errors import StickValidatorError
from .models import (
    Decision,
    HealthState,
    KeyType,
    StickEntry,
    SyncBatch,
)
from .engine import SafeStickCluster
from .legacy import LegacyStickCluster
from .scenario import CanonicalResult, run_canonical, run_pressure, run_acceptance
from .slo import SloThresholds, evaluate_slo
from .config_audit import audit_haproxy_config

__version__ = "0.1.0"

__all__ = [
    "BoundedMap",
    "BoundedQueue",
    "CapacityExceeded",
    "MemoryLimits",
    "StickValidatorError",
    "Decision",
    "HealthState",
    "KeyType",
    "StickEntry",
    "SyncBatch",
    "SafeStickCluster",
    "LegacyStickCluster",
    "CanonicalResult",
    "run_canonical",
    "run_pressure",
    "run_acceptance",
    "SloThresholds",
    "evaluate_slo",
    "audit_haproxy_config",
    "__version__",
]
