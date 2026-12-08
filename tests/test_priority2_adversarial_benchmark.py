"""Adversarial validation and bounded performance tests for Priority 2."""
import unittest

from app.event_contract_v3 import normalize_v3_events
from app.priority2_evaluation import (
    Priority2EvaluationError, detect_all_priority2_rules,
    evaluate_priority2_labeled_scenarios,
)
from app.priority2_benchmark import (
    Priority2BenchmarkError, benchmark_priority2_rules,
)

TS = "2026-12-03T10:00:00Z"


def web(number=1, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001", "event_version": 3,
        "event_type": "web_request_observed", "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01", "timestamp": TS, "simulated": True,
        "request_ref": f"SIMREF-adv{number:08d}", "endpoint_class": "login",
        "http_method": "POST", "path_class": "known", "pattern_codes": [],
        "origin_class": "same_site", "csrf_decision": "passed",
        "request_shape": "well_formed", "response_class": "success", **changes,
    }


class Priority2AdversarialTests(unittest.TestCase):
    def test_parser_rejects_live_or_non_synthetic_event(self):
        with self.assertRaises(ValueError):
            normalize_v3_events([web(simulated=False)])
        with self.assertRaises(ValueError):
            normalize_v3_events([web(event_version=2)])

    def test_parser_rejects_raw_payload_or_sensitive_extra_fields(self):
        for extra in ({"request_body": "synthetic placeholder"},
                      {"authorization_header": "SIMTOKEN-not-a-real-token"},
                      {"ip_address": "192.0.2.1"}):
            with self.subTest(extra=tuple(extra)):
                with self.assertRaises(ValueError):
                    normalize_v3_events([web(**extra)])

    def test_parser_rejects_duplicate_event_and_request_references(self):
        first = web(10)
        duplicate_id = dict(first, request_ref="SIMREF-adv00000011")
        with self.assertRaises(ValueError):
            normalize_v3_events([first, duplicate_id])
        duplicate_ref = web(12, event_id="SIM-" + f"{13:032x}" + "-0001")
        with self.assertRaises(ValueError):
            normalize_v3_events([web(12), duplicate_ref])

    def test_all_rule_registry_rejects_mixed_invalid_batch(self):
        with self.assertRaises(ValueError):
            detect_all_priority2_rules([web(20), web(21, simulated=False)])

    def test_evaluator_rejects_unknown_labels_and_duplicate_scenario_ids(self):
        valid = {"scenario_id": "one", "events": [web(30)], "expected_rule_ids": []}
        with self.assertRaises(Priority2EvaluationError):
            evaluate_priority2_labeled_scenarios([valid, valid], {"WEB-001"})
        invalid = {"scenario_id": "two", "events": [web(31)], "expected_rule_ids": ["NOPE-999"]}
        with self.assertRaises(Priority2EvaluationError):
            evaluate_priority2_labeled_scenarios([invalid], {"WEB-001"})


class Priority2BenchmarkTests(unittest.TestCase):
    def test_benchmark_reports_measurements_without_claiming_acceptance(self):
        result = benchmark_priority2_rules([web(i) for i in range(40, 50)], repeats=3)
        self.assertEqual(result["mode"], "offline_synthetic_only")
        self.assertEqual(result["rule_count"], 30)
        self.assertEqual(result["event_count"], 10)
        self.assertEqual(result["acceptance_status"], "measurement_only_no_threshold_configured")
        self.assertGreaterEqual(result["latency_seconds"]["p95"], result["latency_seconds"]["min"])

    def test_benchmark_bounds_repeats_and_batch_size(self):
        with self.assertRaises(Priority2BenchmarkError):
            benchmark_priority2_rules([web(60)], repeats=2)
        with self.assertRaises(Priority2BenchmarkError):
            benchmark_priority2_rules([web(61), web(62)], repeats=3, max_events=1)


if __name__ == "__main__":
    unittest.main()
