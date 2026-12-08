"""Tests for the offline detector benchmark runner."""

import hashlib
import json
import unittest

from app.performance_benchmarks import (
    _benchmark_operation,
    _percentile_95,
    run_detector_benchmarks,
)


class DetectorBenchmarkTests(unittest.TestCase):
    def test_nearest_rank_p95(self):
        self.assertEqual(_percentile_95([9, 1, 8, 2, 7, 3, 6]), 9)

    def test_benchmark_operation_retains_raw_samples_and_digest(self):
        ticks = iter([0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130])
        expected = hashlib.sha256(
            json.dumps({"stable": True}, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        result = _benchmark_operation(
            lambda: {"stable": True},
            expected_digest=expected,
            warmups=2, repetitions=7, cutoff_seconds=1.0,
            clock=lambda: next(ticks),
        )
        self.assertEqual(result["completed_repetitions"], 7)
        self.assertEqual(len(result["raw_samples_ns"]), 7)

    def test_small_sparse_benchmark_report_is_correct_and_machine_readable(self):
        report = run_detector_benchmarks(
            workload_kinds=("sparse",), sizes=(1,), warmups=2,
            repetitions=7, cutoff_seconds=30.0, git_commit="test-commit",
        )
        self.assertTrue(report["synthetic_only"])
        self.assertTrue(report["labelled_evaluation"]["passed"])
        self.assertEqual(report["environment"]["git_commit"], "test-commit")
        self.assertEqual(len(report["records"]), 7)
        self.assertEqual(
            {record["operation"] for record in report["records"]},
            {"AUTH-001", "AUTH-002", "AUTH-003", "ACCOUNT-001",
             "ACCOUNT-002", "ACCOUNT-003", "aggregate"},
        )
        for record in report["records"]:
            self.assertEqual(record["correctness"], "passed")
            self.assertEqual(record["completed_repetitions"], 7)
            self.assertEqual(len(record["raw_samples_ns"]), 7)
            self.assertEqual(record["status"], "measured")

    def test_rejects_insufficient_repetitions_and_unsorted_sizes(self):
        with self.assertRaises(ValueError):
            run_detector_benchmarks(
                workload_kinds=("sparse",), sizes=(1,), repetitions=6,
            )
        with self.assertRaises(ValueError):
            run_detector_benchmarks(
                workload_kinds=("sparse",), sizes=(500, 100), repetitions=7,
            )


if __name__ == "__main__":
    unittest.main()
