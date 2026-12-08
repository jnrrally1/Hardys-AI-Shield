"""Fixed-label and cross-rule evaluation tests for Priority 3."""
import unittest

from app.priority3_synthetic_scenarios import (
    RULE_IDS, build_priority3_scenarios, evaluate_priority3_scenarios,
)


class PriorityThreeSyntheticEvaluationTests(unittest.TestCase):
    def test_full_corpus_covers_every_rule_positive_and_negative(self):
        scenarios = build_priority3_scenarios()
        self.assertEqual(len(scenarios), 40)
        self.assertEqual(len({s["scenario_id"] for s in scenarios}), 40)
        report = evaluate_priority3_scenarios(scenarios)
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["scenario_count"], 40)
        self.assertEqual(report["required_rule_ids"], list(RULE_IDS))
        self.assertEqual(report["coverage_gaps"], [])
        self.assertEqual(report["replay_mismatches"], [])
        self.assertEqual(report["cross_rule_false_positive_scenarios"], [])
        self.assertEqual(len(report["per_rule"]), 20)
        for rule_id in RULE_IDS:
            item = report["per_rule"][rule_id]
            self.assertEqual((item["tp"], item["fp"], item["tn"], item["fn"]), (1, 0, 39, 0))
            self.assertEqual((item["positive_scenarios"], item["negative_scenarios"]), (1, 39))
            self.assertEqual(item["precision"], 1.0)
            self.assertEqual(item["recall"], 1.0)
            self.assertEqual(item["f1"], 1.0)

    def test_unknown_expected_rule_is_rejected(self):
        scenarios = build_priority3_scenarios()
        scenarios[0]["expected_rule_ids"] = ["UNKNOWN-999"]
        with self.assertRaises(ValueError):
            evaluate_priority3_scenarios(scenarios)

    def test_duplicate_scenario_id_is_rejected(self):
        scenarios = build_priority3_scenarios()
        scenarios[1]["scenario_id"] = scenarios[0]["scenario_id"]
        with self.assertRaises(ValueError):
            evaluate_priority3_scenarios(scenarios)

    def test_uncovered_rule_is_reported_in_partial_scope(self):
        scenarios = build_priority3_scenarios()[:2]
        report = evaluate_priority3_scenarios(scenarios, required_rule_ids=("INFRA-001", "INFRA-002"))
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["coverage_gaps"], ["INFRA-002"])


if __name__ == "__main__":
    unittest.main()
