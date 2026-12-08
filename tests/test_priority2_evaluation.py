"""Tests for the Priority 2 fixed-label evaluation harness."""
import unittest

from app.priority2_evaluation import (
    Priority2EvaluationError, evaluate_priority2_labeled_scenarios,
)

BASE = "2026-12-02T10:00:00Z"


def event(number, pattern_codes):
    return {
        "event_id": f"SIM-{number:032x}-0001", "event_version": 3,
        "event_type": "web_request_observed", "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01", "timestamp": BASE, "simulated": True,
        "request_ref": f"SIMREF-req{number:08d}", "endpoint_class": "login",
        "http_method": "POST", "path_class": "known", "pattern_codes": pattern_codes,
        "origin_class": "same_site", "csrf_decision": "passed",
        "request_shape": "well_formed", "response_class": "client_error",
    }


class Priority2EvaluationTests(unittest.TestCase):
    def test_fixed_labels_compute_true_positive_and_true_negative(self):
        result = evaluate_priority2_labeled_scenarios([
            {"scenario_id": "positive", "events": [event(1, ["sqli"])],
             "expected_rule_ids": ["WEB-001"]},
            {"scenario_id": "negative", "events": [event(2, [])],
             "expected_rule_ids": []},
        ], required_rule_ids={"WEB-001"})
        metric = result["rule_metrics"]["WEB-001"]
        self.assertEqual(result["status"], "complete")
        self.assertEqual((metric["tp"], metric["tn"], metric["fp"], metric["fn"]),
                         (1, 1, 0, 0))
        self.assertEqual(metric["precision"], 1.0)
        self.assertEqual(metric["recall"], 1.0)

    def test_missing_positive_or_negative_coverage_is_not_complete(self):
        result = evaluate_priority2_labeled_scenarios([
            {"scenario_id": "positive", "events": [event(3, ["sqli"])],
             "expected_rule_ids": ["WEB-001"]},
        ], required_rule_ids={"WEB-001"})
        self.assertEqual(result["status"], "incomplete_or_invalid")
        self.assertEqual(result["coverage_gaps"], ["WEB-001"])

    def test_default_full_catalogue_requires_all_thirty_rules(self):
        result = evaluate_priority2_labeled_scenarios([
            {"scenario_id": "negative", "events": [event(4, [])], "expected_rule_ids": []},
        ])
        self.assertEqual(len(result["evaluated_rule_ids"]), 30)
        self.assertEqual(len(result["coverage_gaps"]), 30)

    def test_rejects_duplicate_scenario_ids_and_unknown_rule_labels(self):
        scenario = {"scenario_id": "same", "events": [event(5, [])], "expected_rule_ids": []}
        with self.assertRaises(Priority2EvaluationError):
            evaluate_priority2_labeled_scenarios([scenario, scenario], {"WEB-001"})
        invalid = {"scenario_id": "bad", "events": [event(6, [])], "expected_rule_ids": ["FAKE-001"]}
        with self.assertRaises(Priority2EvaluationError):
            evaluate_priority2_labeled_scenarios([invalid], {"WEB-001"})


if __name__ == "__main__":
    unittest.main()
