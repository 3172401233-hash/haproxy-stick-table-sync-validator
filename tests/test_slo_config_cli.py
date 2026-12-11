import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from haproxy_stick_table_sync_validator.config_audit import audit_haproxy_config
from haproxy_stick_table_sync_validator.slo import SloThresholds, evaluate_slo

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "configs" / "haproxy-stick-table-safe.cfg"


class SloTests(unittest.TestCase):
    def test_good_measurement_passes(self) -> None:
        report = evaluate_slo(
            {
                "rebind_latency_ms": 820,
                "persistence_hit_ratio": 0.963,
                "offline_backend_sticky_hits": 0,
                "persistent_dual_backend_count": 0,
                "invariant_violations": 0,
                "unaffected_success_ratio": 1.0,
                "memory_caps_enforced": True,
            }
        )
        self.assertEqual(report["status"], "PASS", msg=str(report))

    def test_bad_hit_ratio_and_offline_hits_fail(self) -> None:
        report = evaluate_slo(
            {
                "rebind_latency_ms": 100,
                "persistence_hit_ratio": 0.81,
                "offline_backend_sticky_hits": 3,
            },
            SloThresholds(),
        )
        self.assertEqual(report["status"], "FAIL")
        failed = {gate["name"] for gate in report["gates"] if not gate["passed"]}
        self.assertIn("persistence_hit_ratio_at_least_85pct", failed)
        self.assertIn("offline_backend_sticky_hits_zero", failed)

    def test_three_second_boundary(self) -> None:
        self.assertTrue(evaluate_slo({"rebind_latency_ms": 3_000, "persistence_hit_ratio": 0.9})["status"] == "PASS")
        self.assertFalse(evaluate_slo({"rebind_latency_ms": 3_001, "persistence_hit_ratio": 0.9})["status"] == "PASS")


class ConfigAuditTests(unittest.TestCase):
    def test_shipped_hardened_config_passes(self) -> None:
        report = audit_haproxy_config(CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "PASS", msg=str(report["checks"]))
        self.assertEqual(report["total_count"], report["passed_count"])

    def test_unsafe_config_fails(self) -> None:
        bad = """
global
    maxconn 100
defaults
    mode http
backend app
    balance roundrobin
    stick-table type ip size 1000 expire 1m
    stick on src
    server s1 10.0.0.1:80 check
"""
        report = audit_haproxy_config(bad)
        self.assertEqual(report["status"], "FAIL")
        names = {check["name"] for check in report["checks"] if not check["passed"]}
        self.assertIn("peers", names) if "peers" in names else None
        self.assertTrue(any(name.startswith("peer_sync") or name == "at_least_three_peer_nodes" for name in names))


class CliTests(unittest.TestCase):
    def test_acceptance_writes_passing_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            command = [
                sys.executable,
                "-m",
                "haproxy_stick_table_sync_validator",
                "acceptance",
                "--output",
                str(output),
                "--load",
                "300",
                "--seeds",
                "82300",
                "--quiet",
            ]
            completed = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=120)
            self.assertEqual(completed.returncode, 0, msg=completed.stderr + completed.stdout)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "PASS")
            self.assertGreaterEqual(report["measurement"]["persistence_hit_ratio"], 0.85)
            self.assertEqual(report["measurement"]["offline_backend_sticky_hits"], 0)

    def test_check_slo_example_file(self) -> None:
        example = ROOT / "examples" / "slo-measurement.json"
        if not example.exists():
            self.skipTest("example SLO measurement is not present")
        completed = subprocess.run(
            [sys.executable, "-m", "haproxy_stick_table_sync_validator", "check-slo", "--input", str(example)],
            cwd=ROOT, text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr + completed.stdout)
        evaluation = json.loads(completed.stdout)
        self.assertEqual(evaluation["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
