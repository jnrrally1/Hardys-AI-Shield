"""Tests for benchmark report analysis using clearly synthetic timing fixtures."""

import copy
import unittest

from app.performance_analysis import (
    BenchmarkReportError,
    analyze_benchmark_reports,
)


def make_report(kind, name, medians, git_commit="same-commit"):
    records = []
    for size, median in medians:
        records.append({
            "workload_kind": "sparse",
            "event_count": size,
            "operation": name,
            "status": "measured",
            "correctness": "passed",
            "raw_samples_ns": [median - 1, median, median + 1],
            "median_ns": median,
            "minimum_ns": median - 1,
            "maximum_ns": median + 1,
            "p95_ns": median + 1,
        })
    return {
        "report_version": 1,
        "benchmark": kind,
        "synthetic_only": True,
        "environment": {
            "python_version": "3.13.test",
            "python_implementation": "CPython",
            "platform": "test-platform",
            "system": "TestOS",
            "processor": "test-cpu",
            "cpu_count": 4,
            "git_commit": git_commit,
        },
        "workload_kinds": ["sparse"],
        "records": records,
    }


class PerformanceAnalysisTests(unittest.TestCase):
    def test_analyzes_samples_scaling_and_throughput_basis(self):
        detector = make_report("detector-only", "AUTH-001", [(100, 1000), (500, 3000)])
        evidence = make_report("evidence-pipeline", "internal_replay_verification",
                               [(100, 2000), (500, 8000)])
        report = analyze_benchmark_reports(detector, evidence)
        self.assertTrue(report["synthetic_only"])
        self.assertTrue(report["environment_comparison"]["directly_comparable"])
        self.assertEqual(len(report["operation_summaries"]), 4)
        self.assertEqual(len(report["adjacent_size_scaling"]), 2)
        self.assertEqual(
            report["operation_summaries"][0]["throughput_basis"],
            "input events processed per measured operation",
        )
        self.assertEqual(report["optimization_decision"]["status"],
                         "awaiting_measured_reports")

    def test_mismatched_revision_disables_direct_comparison(self):
        detector = make_report("detector-only", "AUTH-001", [(100, 1000)])
        evidence = make_report("evidence-pipeline", "internal_replay_verification",
                               [(100, 2000)], git_commit="different-commit")
        report = analyze_benchmark_reports(detector, evidence)
        self.assertFalse(report["environment_comparison"]["directly_comparable"])
        self.assertIn("git_commit", report["environment_comparison"]["differences"])

    def test_rejects_invalid_raw_samples_and_non_synthetic_report(self):
        detector = make_report("detector-only", "AUTH-001", [(100, 1000)])
        evidence = make_report("evidence-pipeline", "internal_replay_verification",
                               [(100, 2000)])
        changed = copy.deepcopy(detector)
        changed["records"][0]["raw_samples_ns"] = [1000, -1, 1001]
        with self.assertRaises(BenchmarkReportError):
            analyze_benchmark_reports(changed, evidence)
        changed = copy.deepcopy(evidence)
        changed["synthetic_only"] = False
        with self.assertRaises(BenchmarkReportError):
            analyze_benchmark_reports(detector, changed)


if __name__ == "__main__":
    unittest.main()
