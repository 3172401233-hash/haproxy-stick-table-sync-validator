from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Sequence

from .scenario import (
    run_acceptance,
    run_canonical,
    run_legacy_canonical,
    run_pressure,
)
from .slo import evaluate_slo


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False))


def _parse_seeds(value: str) -> tuple[int, ...]:
    return tuple(int(item.strip()) for item in value.split(",") if item.strip())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="haproxy-stick-table-sync-validator",
        description="Deterministic HAProxy stick-table sync safety validator.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="Run the canonical incident and negative control.")
    demo.add_argument("--load", type=int, default=2_000, help="Deterministic background requests.")
    demo.add_argument("--seed", type=int, default=82300)
    demo.add_argument("--json", action="store_true", help="Print machine-readable summary.")

    acceptance = subparsers.add_parser("acceptance", help="Run gates, pressure and config audit.")
    acceptance.add_argument("--output", default="artifacts/acceptance-report.json")
    acceptance.add_argument("--load", type=int, default=12_000)
    acceptance.add_argument("--seeds", default="82300")
    acceptance.add_argument("--quiet", action="store_true")

    pressure = subparsers.add_parser("pressure", help="Fill all bounded state stores.")
    pressure.add_argument("--json", action="store_true")

    benchmark = subparsers.add_parser("benchmark", help="Run a deterministic routing workload.")
    benchmark.add_argument("--requests", type=int, default=20_000)
    benchmark.add_argument("--seed", type=int, default=82300)

    check_slo = subparsers.add_parser("check-slo", help="Evaluate a real or modeled SLO JSON file.")
    check_slo.add_argument("--input", required=True)

    return parser


def _demo(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    safe = run_canonical(load_requests=args.load, seed=args.seed)
    legacy = run_legacy_canonical(load_requests=min(args.load, 4_000), seed=args.seed)
    elapsed = round(time.perf_counter() - started, 3)
    if args.json:
        _print_json(
            {
                "safe": safe.to_dict(),
                "legacy": legacy,
                "elapsed_seconds": elapsed,
            }
        )
        return 0 if safe.passed and legacy["all_pathologies_detected"] else 1

    print("HAProxy stick-table sync canonical validation")
    print(f"safe status: {'PASS' if safe.passed else 'FAIL'} ({len(safe.gates)} gates)")
    print(
        f"hit ratio: {safe.metrics['persistence_hit_ratio']:.4f} "
        f"({safe.metrics['sticky_hits']}/{safe.metrics['persistence_requests']})"
    )
    print(f"offline sticky hits: {safe.metrics['offline_sticky_hits']}")
    print(
        "max rebind/reset convergence ms: "
        f"{max(safe.metrics['rebind_latencies_ms'] + [safe.reset_convergence_ms, 100])}"
    )
    print(f"invariant violations: {len(safe.violations)}")
    print(f"stale/rejection codes: {safe.metrics['rejection_counts']}")
    print(
        "legacy pathologies detected: "
        f"{sum(legacy['pathologies']['detected'].values())}/{len(legacy['pathologies']['detected'])}"
    )
    print(f"legacy offline sticky hits: {legacy['metrics']['offline_sticky_hits']}")
    print(f"elapsed seconds: {elapsed}")
    return 0 if safe.passed and legacy["all_pathologies_detected"] else 1


def _acceptance(args: argparse.Namespace) -> int:
    seeds = _parse_seeds(args.seeds)
    report = run_acceptance(
        output=args.output if args.output != "-" else None,
        load_requests=args.load,
        seeds=seeds,
    )
    if args.output != "-" and not args.quiet:
        print(f"report written: {args.output}")
    if not args.quiet:
        print(f"acceptance status: {report['status']}")
        print(
            f"hit ratio: {report['measurement']['persistence_hit_ratio']:.4f}; "
            f"offline hits: {report['measurement']['offline_backend_sticky_hits']}; "
            f"rebind ms: {report['measurement']['rebind_latency_ms']}"
        )
        for gate in report["gates"]:
            print(f"[{'PASS' if gate['passed'] else 'FAIL'}] {gate['name']}")
    if args.output == "-":
        _print_json(report)
    return 0 if report["status"] == "PASS" else 1


def _pressure(args: argparse.Namespace) -> int:
    report = run_pressure()
    if args.json:
        _print_json(report)
    else:
        print(f"pressure status: {report['status']}")
        for check in report["checks"]:
            print(
                f"[{'PASS' if check['hard_cap_enforced'] and check['within_entry_limit'] else 'FAIL'}] "
                f"{check['store']}: entries={check['entries']}/{check['max_entries']} "
                f"rejections={check['rejections']} evictions={check['evictions']}"
            )
    return 0 if report["status"] == "PASS" else 1


def _benchmark(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    result = run_canonical(load_requests=args.requests, seed=args.seed)
    elapsed = time.perf_counter() - started
    throughput = int(result.metrics["requests_total"] / elapsed) if elapsed > 0 else 0
    _print_json(
        {
            "requests": result.metrics["requests_total"],
            "elapsed_seconds": round(elapsed, 4),
            "requests_per_second": throughput,
            "persistence_hit_ratio": result.metrics["persistence_hit_ratio"],
            "offline_sticky_hits": result.metrics["offline_sticky_hits"],
            "passed": result.passed,
        }
    )
    return 0 if result.passed else 1


def _check_slo(args: argparse.Namespace) -> int:
    measurement = json.loads(Path(args.input).read_text(encoding="utf-8"))
    evaluation = evaluate_slo(measurement)
    _print_json(evaluation)
    return 0 if evaluation["status"] == "PASS" else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        return _demo(args)
    if args.command == "acceptance":
        return _acceptance(args)
    if args.command == "pressure":
        return _pressure(args)
    if args.command == "benchmark":
        return _benchmark(args)
    if args.command == "check-slo":
        return _check_slo(args)
    parser.error(f"unknown command: {args.command}")
    return 2
