"""Smoke and contract tests for the offline performance benchmark runner."""

import unittest

from app.performance_benchmark import benchmark_workload, run_benchmark


class PerformanceBenchmarkTests(unittest.TestCase):
    def test_small_sparse_smoke_exercises_every_operation(self):
        report = benchmark_workload(
            "sparse", 10, warmups=0, repetitions=1, cutoff_seconds=30,
        )
        self.assertTrue(report["workload"]["synthetic_only"])
        self.assertEqual(report["correctness_preflight"]["strict_parser"], "passed")
        self.assertEqual(
            report["correctness_preflight"]["independent_evidence_replay"], "matched",
        )
        self.assertEqual(len(report["operations"]), 10)
        for operation in report["operations"]:
            with self.subTest(operation=operation["operation"]):
                self.assertTrue(operation["correctness"])
                self.assertEqual(operation["summary"]["repetitions"], 1)
                self.assertEqual(len(operation["summary"]["raw_elapsed_ns"]), 1)
                self.assertGreaterEqual(operation["summary"]["minimum_ns"], 0)

    def test_run_report_records_environment_and_p95_convention(self):
        report = run_benchmark(
            sizes=(5,), kinds=("sparse",), warmups=0, repetitions=1,
            cutoff_seconds=30,
        )
        self.assertTrue(report["synthetic_only"])
        self.assertEqual(report["environment"]["timer"], "time.perf_counter_ns")
        self.assertIn("nearest-rank", report["environment"]["p95_convention"])
        self.assertEqual(len(report["results"]), 1)

    def test_invalid_benchmark_parameters_are_rejected(self):
        for args in (
            {"sizes": ()},
            {"sizes": (0,)},
            {"sizes": (True,)},
            {"kinds": ("unknown",)},
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    run_benchmark(**args)


if __name__ == "__main__":
    unittest.main()
