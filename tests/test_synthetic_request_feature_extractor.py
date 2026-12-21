"""Tests for the synthetic-only transient request feature extractor."""
import unittest

from app.priority2_detections import detect_sql_injection_indicators
from app.synthetic_request_feature_extractor import (
    MAX_SAMPLE_LENGTH, SyntheticFeatureExtractionError,
    extract_synthetic_request_features,
)


def sample(value, **overrides):
    record = {
        "event_id": "SIM-" + "c" * 32 + "-0001",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": "2026-01-01T10:00:00Z",
        "simulated": True,
        "request_ref": "SIMREF-sample0001",
        "endpoint_class": "login",
        "http_method": "POST",
        "path_class": "known",
        "origin_class": "same_site",
        "csrf_decision": "passed",
        "request_shape": "well_formed",
        "response_class": "success",
        "synthetic_request_sample": value,
    }
    record.update(overrides)
    return record


class SyntheticRequestFeatureExtractorTests(unittest.TestCase):
    def test_benign_sample_produces_no_patterns_and_does_not_leak_sample(self):
        event = extract_synthetic_request_features(sample("/account?view=summary"))
        self.assertEqual(event["pattern_codes"], [])
        self.assertNotIn("synthetic_request_sample", event)

    def test_benign_file_parameter_is_not_classified_as_file_inclusion(self):
        for value in ("/download?file=template.inc", "/account?include=profile"):
            with self.subTest(value=value):
                event = extract_synthetic_request_features(sample(value))
                self.assertNotIn("file_inclusion", event["pattern_codes"])

    def test_synthetic_sample_maps_multiple_web_indicators(self):
        event = extract_synthetic_request_features(sample(
            "/search?q=' OR 1=1&next=../private&file=../private/template.inc"
        ))
        self.assertEqual(
            event["pattern_codes"],
            ["sqli", "path_traversal", "file_inclusion"],
        )

    def test_explicit_remote_or_stream_include_target_is_classified(self):
        for value in (
            "/view?file=https://example.invalid/payload",
            "/view?include=php://filter/resource=config",
            "/view?template=../private/template.inc",
        ):
            with self.subTest(value=value):
                event = extract_synthetic_request_features(sample(value))
                self.assertIn("file_inclusion", event["pattern_codes"])

    def test_percent_encoded_indicators_are_examined_once_decoded(self):
        sqli = extract_synthetic_request_features(
            sample("/search?q=%27%20OR%201%3D1")
        )
        traversal = extract_synthetic_request_features(
            sample("/view?next=%252e%252e%252fprivate")
        )
        self.assertIn("sqli", sqli["pattern_codes"])
        self.assertIn("path_traversal", traversal["pattern_codes"])

    def test_extracted_event_reaches_existing_web_detector(self):
        event = extract_synthetic_request_features(sample("/search?q=' OR 1=1"))
        alerts = detect_sql_injection_indicators([event])
        self.assertEqual([alert["rule_id"] for alert in alerts], ["WEB-001"])

    def test_xss_and_command_injection_feature_shapes(self):
        xss = extract_synthetic_request_features(sample("/search?q=<script>"))
        shell = extract_synthetic_request_features(sample("/run; whoami $(whoami)"))
        self.assertIn("xss", xss["pattern_codes"])
        self.assertIn("command_injection", shell["pattern_codes"])

    def test_malformed_percent_encoding_is_classified(self):
        event = extract_synthetic_request_features(sample("/search?q=%ZZ"))
        self.assertIn("malformed", event["pattern_codes"])
        self.assertEqual(event["request_shape"], "malformed")

    def test_non_synthetic_or_nonfictional_sources_are_rejected(self):
        for overrides in (
            {"simulated": False},
            {"username": "real_person"},
            {"simulated_source_id": "production_server"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(SyntheticFeatureExtractionError):
                    extract_synthetic_request_features(sample("/home", **overrides))

    def test_unbounded_or_nonprintable_samples_are_rejected(self):
        with self.assertRaises(SyntheticFeatureExtractionError):
            extract_synthetic_request_features(sample("x" * (MAX_SAMPLE_LENGTH + 1)))
        with self.assertRaises(SyntheticFeatureExtractionError):
            extract_synthetic_request_features(sample("/home\nsecret"))

    def test_unexpected_fields_are_rejected(self):
        with self.assertRaises(SyntheticFeatureExtractionError):
            extract_synthetic_request_features(sample("/home", raw_log_line="/home"))


if __name__ == "__main__":
    unittest.main()
