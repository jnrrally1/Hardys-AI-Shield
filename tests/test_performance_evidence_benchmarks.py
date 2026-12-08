"""Tests for isolated offline evidence pipeline benchmarks."""

import unittest

from app.performance_evidence_benchmarks import (
    OPERATIONS,
    _batch_id_for,
    run_evidence_pipeline_benchmarks,
)


class EvidencePipelineBenchmarkTests(unittest.TestCase):
    def test_batch_identity_is_stable_for_dataset_digest(self):
        digest = "a" * 64
        self.assertEqual(_batch_id_for(digest), _batch_id_for(digest))
        self.assertNotEqual(_batch_id_for(digest), _batch_id_for("b" * 64))

    def test_small_sparse_pipeline_smoke(self):
        report = run_evidence_pipeline_benchmarks(
            workload_kinds=("sparse",), sizes=(1,), warmups=2,
            repetitions=7, cutoff_seconds=30.0, git_commit="test-commit",
        )
        self.assertTrue(report["synthetic_only"])
        self.assertEqual(report["environment"]["git_commit"], "test-commit")
        self.assertEqual(report["operations"], list(OPERATIONS))
        self.assertEqual(len(report["records"]), len(OPERATIONS))
        for record in report["records"]:
            self.assertEqual(record["correctness"], "passed")
            self.assertEqual(record["status"], "measured")
            self.assertEqual(record["completed_repetitions"], 7)
            self.assertEqual(len(record["raw_samples_ns"]), 7)
            self.assertTrue(record["evidence_replay_preflight"] == "matched")
            self.assertTrue(record["fresh_temporary_database_per_sample"]
                            or record["operation"] == "evidence_construction")

    def test_rejects_invalid_benchmark_parameters(self):
        with self.assertRaises(ValueError):
            run_evidence_pipeline_benchmarks(
                workload_kinds=("sparse",), sizes=(1,), repetitions=6,
            )
        with self.assertRaises(ValueError):
            run_evidence_pipeline_benchmarks(
                workload_kinds=("sparse",), sizes=(500, 100), repetitions=7,
            )
        with self.assertRaises(ValueError):
            run_evidence_pipeline_benchmarks(
                workload_kinds=("sparse",), sizes=(1,), cutoff_seconds=float("inf"),
            )


if __name__ == "__main__":
    unittest.main()
