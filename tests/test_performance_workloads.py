"""Tests for deterministic, parser-valid performance workloads."""

import unittest

from app.log_parser import normalize_events
from app.performance_workloads import WORKLOAD_KINDS, build_workload


class PerformanceWorkloadTests(unittest.TestCase):
    def test_all_workload_shapes_are_deterministic_and_parser_valid(self):
        for kind in WORKLOAD_KINDS:
            with self.subTest(kind=kind):
                first = build_workload(kind, 120, seed=41)
                second = build_workload(kind, 120, seed=41)
                self.assertEqual(first, second)
                self.assertEqual(len(normalize_events(first["events"])), 120)
                self.assertEqual(first["manifest"]["event_count"], 120)
                self.assertEqual(len(first["manifest"]["dataset_sha256"]), 64)
                self.assertTrue(first["manifest"]["synthetic_only"])

    def test_seed_is_recorded_and_changes_manifest_identity(self):
        first = build_workload("mixed", 40, seed=1)
        second = build_workload("mixed", 40, seed=2)
        self.assertEqual(first["events"], second["events"])
        self.assertNotEqual(first["manifest"]["seed"], second["manifest"]["seed"])
        self.assertEqual(first["manifest"]["dataset_sha256"],
                         second["manifest"]["dataset_sha256"])

    def test_same_timestamp_workload_has_one_timestamp(self):
        result = build_workload("same_timestamp", 50)
        self.assertEqual(len({event["timestamp"] for event in result["events"]}), 1)

    def test_sparse_workload_is_baseline_conforming(self):
        result = build_workload("sparse", 500)
        self.assertEqual({event["username"] for event in result["events"]},
                         {"fictional_user_04"})
        self.assertEqual({event["event_type"] for event in result["events"]},
                         {"login_success"})
        self.assertEqual({event["simulated_source_id"] for event in result["events"]},
                         {"sim_src_02"})

    def test_rejects_invalid_workload_parameters(self):
        for kind, count, seed in (
            ("unknown", 10, 1), ("sparse", 0, 1), ("sparse", 20_001, 1),
            ("sparse", True, 1), ("sparse", 10, -1), ("sparse", 10, True),
        ):
            with self.subTest(kind=kind, count=count, seed=seed):
                with self.assertRaises(ValueError):
                    build_workload(kind, count, seed)


if __name__ == "__main__":
    unittest.main()
