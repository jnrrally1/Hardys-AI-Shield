"""Fixed-label evaluation tests for the expanded Priority 1 rule catalogue."""

import unittest

from app.additional_evaluation import (
    RULE_IDS, build_additional_scenarios, evaluate_additional_rules,
)


class AdditionalRuleEvaluationTests(unittest.TestCase):
    def test_catalogue_has_one_independent_positive_and_negative_per_rule(self):
        scenarios = build_additional_scenarios()
        self.assertEqual(len(scenarios), 24)
        self.assertEqual({scenario["rule_id"] for scenario in scenarios}, set(RULE_IDS))
        for rule_id in RULE_IDS:
            own = [scenario for scenario in scenarios if scenario["rule_id"] == rule_id]
            self.assertEqual(len(own), 2)
            self.assertEqual({scenario["expected_alert"] for scenario in own}, {True, False})

    def test_all_twelve_rules_match_fixed_synthetic_labels(self):
        report = evaluate_additional_rules()
        self.assertTrue(report["passed"])
        self.assertEqual(report["rule_count"], 12)
        self.assertEqual(report["scenario_count"], 24)
        self.assertTrue(all(item["passed"] for item in report["scenario_results"]))
        for metrics in report["per_rule"].values():
            self.assertEqual(metrics["tp"], 1)
            self.assertEqual(metrics["tn"], 1)
            self.assertEqual(metrics["fp"], 0)
            self.assertEqual(metrics["fn"], 0)
            self.assertEqual(metrics["precision"], 1.0)
            self.assertEqual(metrics["recall"], 1.0)

    def test_scenarios_are_rebuilt_without_shared_mutable_event_state(self):
        first = build_additional_scenarios()
        first[0]["events"][0]["username"] = "changed"
        second = build_additional_scenarios()
        self.assertEqual(second[0]["events"][0]["username"], "fictional_user_01")


if __name__ == "__main__":
    unittest.main()
