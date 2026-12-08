"""Reviewed fixed-label scenario corpus coverage tests."""
import unittest

from app.priority2_synthetic_scenarios import (
    build_priority2_web_scenarios, evaluate_priority2_web_scenarios,
)


class Priority2SyntheticScenarioTests(unittest.TestCase):
    def test_web_corpus_has_positive_and_negative_for_each_web_rule(self):
        scenarios = build_priority2_web_scenarios()
        self.assertEqual(len(scenarios), 20)
        result = evaluate_priority2_web_scenarios()
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["scenario_count"], 20)
        self.assertEqual(result["coverage_gaps"], [])
        self.assertEqual(result["independent_replay_mismatches"], [])
        for rule_id, metrics in result["rule_metrics"].items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(metrics["positive_scenarios"], 1)
                self.assertEqual(metrics["negative_scenarios"], 19)
                self.assertEqual(metrics["tp"], 1)
                self.assertEqual(metrics["fn"], 0)
                self.assertEqual(metrics["fp"], 0)
                self.assertEqual(metrics["tn"], 19)


if __name__ == "__main__":
    unittest.main()
