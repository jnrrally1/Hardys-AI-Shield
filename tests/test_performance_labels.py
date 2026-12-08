"""Tests for independent ground-truth performance labels."""

import unittest

from app.performance_labels import (
    CANONICALIZATION,
    build_labelled_catalogue,
    evaluate_labelled_catalogue,
)


class PerformanceLabelCatalogueTests(unittest.TestCase):
    def test_catalogue_manifest_and_digest_are_deterministic(self):
        first = build_labelled_catalogue()
        second = build_labelled_catalogue()
        self.assertEqual(first, second)
        self.assertEqual(first["canonicalization"], CANONICALIZATION)
        self.assertEqual(first["catalogue_version"], 1)
        self.assertTrue(first["synthetic_only"])
        self.assertEqual(len(first["catalogue_sha256"]), 64)
        self.assertEqual(first["scenario_count"], len(first["scenarios"]))
        self.assertEqual(first["rule_ids"], [
            "AUTH-001", "AUTH-002", "AUTH-003",
            "ACCOUNT-001", "ACCOUNT-002", "ACCOUNT-003",
        ])

    def test_labels_cover_positive_and_negative_cases_for_each_rule(self):
        catalogue = build_labelled_catalogue()
        self.assertEqual(catalogue["scenario_count"], 18)
        for rule_id, counts in catalogue["per_rule"].items():
            with self.subTest(rule_id=rule_id):
                self.assertGreater(counts["positive_scenarios"], 0)
                self.assertGreater(counts["negative_scenarios"], 0)
                self.assertEqual(
                    counts["positive_scenarios"] + counts["negative_scenarios"],
                    catalogue["scenario_count"],
                )

    def test_catalogue_is_detached_from_frozen_source_objects(self):
        first = build_labelled_catalogue()
        original_id = first["scenarios"][0]["events"][0]["event_id"]
        first["scenarios"][0]["events"][0]["event_id"] = "changed"
        second = build_labelled_catalogue()
        self.assertEqual(second["scenarios"][0]["events"][0]["event_id"], original_id)

    def test_evaluation_report_carries_catalogue_identity_and_metrics(self):
        result = evaluate_labelled_catalogue()
        self.assertEqual(
            result["catalogue"]["catalogue_sha256"],
            build_labelled_catalogue()["catalogue_sha256"],
        )
        report = result["evaluation"]
        self.assertEqual(report["scenario_count"], 18)
        self.assertEqual(report["exception_count"], 0)
        self.assertEqual(report["invalid_input_checks"]["failed"], 0)
        self.assertTrue(report["evaluation_complete"])
        self.assertTrue(report["passed"])


if __name__ == "__main__":
    unittest.main()
