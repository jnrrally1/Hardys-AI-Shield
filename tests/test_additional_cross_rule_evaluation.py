"""Combined cross-rule tests for the Priority 1 additional detectors."""
import unittest

from app.additional_evaluation import RULE_IDS, build_additional_scenarios
from app.additional_cross_rule_evaluation import evaluate_additional_cross_rule_scenarios


class AdditionalCrossRuleEvaluationTests(unittest.TestCase):
    def test_all_twelve_rules_across_their_contract_families(self):
        scenarios = build_additional_scenarios()
        self.assertEqual(len(scenarios), 24)
        report = evaluate_additional_cross_rule_scenarios(scenarios)
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["scenario_count"], 24)
        self.assertEqual(report["rule_count"], 12)
        self.assertEqual(report["coverage_gaps"], [])
        self.assertEqual(report["replay_mismatches"], [])
        self.assertEqual(report["cross_rule_false_positive_scenarios"], [])
        for rule_id in RULE_IDS:
            with self.subTest(rule_id=rule_id):
                item = report["per_rule"][rule_id]
                self.assertEqual(item["tp"], 1)
                self.assertEqual(item["fn"], 0)
                self.assertEqual(item["fp"], 0)
                self.assertEqual(item["tn"], 11)
                self.assertEqual(item["positive_scenarios"], 1)
                self.assertEqual(item["negative_scenarios"], 11)

    def test_duplicate_scenario_ids_are_rejected(self):
        scenarios = build_additional_scenarios()
        scenarios[1]["scenario_id"] = scenarios[0]["scenario_id"]
        with self.assertRaises(ValueError):
            evaluate_additional_cross_rule_scenarios(scenarios)


if __name__ == "__main__":
    unittest.main()
