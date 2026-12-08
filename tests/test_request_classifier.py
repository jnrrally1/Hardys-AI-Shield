"""Tests for the privacy-preserving synthetic request classifier."""
import unittest

from app.priority2_detections import detect_sql_injection_indicators
from app.request_classifier import (
    FEATURE_CODES, RequestClassificationError,
    classify_synthetic_request, classify_synthetic_requests,
)


def record(features=None, **overrides):
    value = {
        "event_id": "SIM-" + "a" * 32 + "-0001",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": "2026-01-01T10:00:00Z",
        "simulated": True,
        "request_ref": "SIMREF-request0001",
        "endpoint_class": "login",
        "http_method": "POST",
        "path_class": "known",
        "origin_class": "same_site",
        "csrf_decision": "passed",
        "request_shape": "well_formed",
        "response_class": "success",
        "feature_codes": list(features or []),
    }
    value.update(overrides)
    return value


class RequestClassifierTests(unittest.TestCase):
    def test_clean_synthetic_request_has_no_pattern_codes(self):
        event = classify_synthetic_request(record())
        self.assertEqual(event["pattern_codes"], [])
        self.assertEqual(event["event_version"], 3)
        self.assertIs(event["simulated"], True)

    def test_sqli_requires_both_structural_observations(self):
        one = classify_synthetic_request(record(["quote_delimiter_observed"]))
        both = classify_synthetic_request(record([
            "quote_delimiter_observed", "boolean_operator_pair_observed"
        ]))
        self.assertNotIn("sqli", one["pattern_codes"])
        self.assertEqual(both["pattern_codes"], ["sqli"])

    def test_classified_event_flows_into_existing_web_detector(self):
        event = classify_synthetic_request(record([
            "quote_delimiter_observed", "boolean_operator_pair_observed"
        ]))
        alerts = detect_sql_injection_indicators([event])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "WEB-001")
        self.assertEqual(alerts[0]["pattern_code"], "sqli")

    def test_command_injection_requires_both_observations(self):
        partial = classify_synthetic_request(record([
            "shell_control_operator_observed"
        ]))
        complete = classify_synthetic_request(record([
            "shell_control_operator_observed",
            "shell_substitution_shape_observed",
        ]))
        self.assertNotIn("command_injection", partial["pattern_codes"])
        self.assertIn("command_injection", complete["pattern_codes"])

    def test_other_structural_indicators_are_mapped(self):
        event = classify_synthetic_request(record([
            "script_tag_context_observed",
            "parent_directory_segment_observed",
            "include_target_shape_observed",
            "invalid_percent_encoding_observed",
        ]))
        self.assertEqual(
            event["pattern_codes"],
            ["xss", "path_traversal", "file_inclusion", "malformed"],
        )
        self.assertEqual(event["request_shape"], "malformed")

    def test_unknown_or_duplicate_features_are_rejected(self):
        for features in (["sqli"], ["quote_delimiter_observed"] * 2):
            with self.subTest(features=features):
                with self.assertRaises(RequestClassificationError):
                    classify_synthetic_request(record(features))

    def test_raw_request_content_and_unexpected_fields_are_rejected(self):
        with self.assertRaises(RequestClassificationError):
            classify_synthetic_request(record(raw_request="SELECT * FROM users"))
        with self.assertRaises(RequestClassificationError):
            classify_synthetic_request(record(simulated=False))

    def test_batch_rejects_duplicate_ids_and_request_refs(self):
        first = record()
        second = record()
        second["event_id"] = "SIM-" + "b" * 32 + "-0002"
        with self.assertRaises(RequestClassificationError):
            classify_synthetic_requests([first, second])
        second["request_ref"] = "SIMREF-request0002"
        self.assertEqual(len(classify_synthetic_requests([first, second])), 2)

    def test_batch_is_deterministically_sorted(self):
        first = record()
        second = record()
        first["timestamp"] = "2026-01-01T10:00:02Z"
        second["timestamp"] = "2026-01-01T10:00:01Z"
        second["event_id"] = "SIM-" + "b" * 32 + "-0002"
        second["request_ref"] = "SIMREF-request0002"
        result = classify_synthetic_requests([first, second])
        self.assertEqual(result[0]["timestamp"], "2026-01-01T10:00:01Z")

    def test_feature_allowlist_is_explicit(self):
        self.assertEqual(len(FEATURE_CODES), 9)


if __name__ == "__main__":
    unittest.main()
