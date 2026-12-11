import unittest

from haproxy_stick_table_sync_validator.scenario import (
    run_canonical,
    run_legacy_canonical,
    run_pressure,
)


class CanonicalScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.safe = run_canonical(load_requests=1_000, seed=82300)
        cls.legacy = run_legacy_canonical(load_requests=1_000, seed=82300)

    def test_safe_all_gates_pass(self) -> None:
        self.assertTrue(self.safe.passed)
        failed = [gate for gate in self.safe.gates if not gate["passed"]]
        self.assertEqual(failed, [], msg=str(failed))

    def test_required_slo_thresholds(self) -> None:
        metrics = self.safe.metrics
        self.assertGreaterEqual(metrics["persistence_hit_ratio"], 0.85)
        self.assertEqual(metrics["offline_sticky_hits"], 0)
        self.assertEqual(len(self.safe.violations), 0)
        max_latency = max(metrics["rebind_latencies_ms"] + [self.safe.reset_convergence_ms])
        self.assertLessEqual(max_latency, 3_000)

    def test_canonical_clients_converge_to_one_backend(self) -> None:
        trace = self.safe.engine.client_trace
        alice_post = [item for item in trace["alice-82300"] if item["at"] >= 1_150]
        self.assertTrue(alice_post)
        self.assertEqual({item["server_ref"] for item in alice_post}, {"payments/s2#gen1"})

        carol = trace["carol-new-82300"]
        self.assertTrue(carol)
        self.assertTrue(all(item["server_ref"] == "payments/s3#gen1" for item in carol))

        dave_hits = [
            item for item in trace["dave-reuse-82300"]
            if item["status"] == "HIT" and item["server_ref"] == "payments/s1#gen2"
        ]
        self.assertTrue(dave_hits)

    def test_stale_and_reuse_attacks_are_fenced(self) -> None:
        codes = self.safe.metrics["rejection_counts"]
        self.assertGreaterEqual(codes.get("PERSISTENCE_ENTRY_EXPIRED", 0), 1)
        self.assertGreaterEqual(codes.get("SERVER_IDENTITY_GENERATION_REUSED", 0), 1)
        self.assertGreaterEqual(codes.get("STALE_HEALTH_SERVER_GENERATION", 0), 1)
        self.assertGreaterEqual(codes.get("RESURRECTED_DELETED_ENTRY", 0), 1)
        self.assertGreaterEqual(codes.get("SOURCE_ADDRESS_EPOCH_MISMATCH", 0), 1)
        self.assertEqual(self.safe.engine.get_server("payments", "s1").health.value, "UP")
        self.assertEqual(self.safe.engine.get_server("payments", "s1").generation, 2)

    def test_legacy_negative_control_detects_every_pathology(self) -> None:
        self.assertTrue(self.legacy["all_pathologies_detected"])
        detected = self.legacy["pathologies"]["detected"]
        for name, expected in detected.items():
            self.assertTrue(expected, msg=name)
        self.assertGreater(self.legacy["metrics"]["offline_sticky_hits"], 0)
        self.assertIn("alice-82300", self.legacy["pathologies"]["dual_backend_clients"])

    def test_multiple_seeds_remain_safe(self) -> None:
        for seed in (7, 42, 101):
            result = run_canonical(load_requests=500, seed=seed)
            self.assertTrue(result.passed, msg=f"seed {seed} failed: {result.gates}")
            self.assertGreaterEqual(result.metrics["persistence_hit_ratio"], 0.85)

    def test_pressure_reports_all_caps(self) -> None:
        pressure = run_pressure()
        self.assertEqual(pressure["status"], "PASS")
        names = {check["store"] for check in pressure["checks"]}
        self.assertEqual(
            names,
            {"stick_entries", "server_map", "waiting_connections", "sync_batches", "table_snapshots"},
        )


if __name__ == "__main__":
    unittest.main()
