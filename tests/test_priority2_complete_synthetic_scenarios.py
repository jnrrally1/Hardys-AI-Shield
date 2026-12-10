"""Full-catalogue Priority 2 cross-domain fixed-label evaluation tests."""
import unittest

from app.priority2_complete_synthetic_scenarios import (
    PRIORITY2_ALL_RULE_IDS,
    build_priority2_complete_scenarios,
    evaluate_priority2_complete_scenarios,
)


class Priority2CompleteSyntheticScenarioTests(unittest.TestCase):
    def test_all_thirty_rules_are_evaluated_across_all_sixty_scenarios(self):
        scenarios = build_priority2_complete_scenarios()
        self.assertEqual(len(scenarios), 60)
        self.assertEqual(len({item["scenario_id"] for item in scenarios}), 60)
        result = evaluate_priority2_complete_scenarios()
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["scenario_count"], 60)
        self.assertEqual(result["evaluated_rule_ids"], sorted(PRIORITY2_ALL_RULE_IDS))
        self.assertEqual(result["coverage_gaps"], [])
        self.assertEqual(result["independent_replay_mismatches"], [])
        for rule_id in sorted(PRIORITY2_ALL_RULE_IDS):
            metrics = result["rule_metrics"][rule_id]
            with self.subTest(rule_id=rule_id):
                self.assertEqual(metrics["positive_scenarios"], 1)
                self.assertEqual(metrics["negative_scenarios"], 59)
                self.assertEqual(metrics["tp"], 1)
                self.assertEqual(metrics["fn"], 0)
                self.assertEqual(metrics["fp"], 0)
                self.assertEqual(metrics["tn"], 59)


if __name__ == "__main__":
    unittest.main()
