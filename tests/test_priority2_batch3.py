"""Synthetic tests for Priority 2 web rules WEB-007 through WEB-009."""

import unittest
from datetime import datetime, timezone

from app.priority2_detections import (
    detect_sql_injection_indicators, detect_xss_indicators, detect_csrf_indicators,
    detect_path_traversal_indicators, detect_file_inclusion_indicators,
    detect_command_injection_indicators, detect_directory_enumeration_indicators,
    detect_sensitive_endpoint_probing, detect_suspicious_http_method_usage,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

TS = datetime(2026, 9, 3, 9, 0, 0, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def web(number, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "web_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": TS,
        "simulated": True,
        "request_ref": f"SIMREF-web{number:05d}",
        "endpoint_class": "account",
        "http_method": "GET",
        "path_class": "known",
        "pattern_codes": [],
        "origin_class": "same_site",
        "csrf_decision": "passed",
        "request_shape": "well_formed",
        "response_class": "success",
        **changes,
    }


def all_alerts(events):
    return (
        detect_sql_injection_indicators(events)
        + detect_xss_indicators(events)
        + detect_csrf_indicators(events)
        + detect_path_traversal_indicators(events)
        + detect_file_inclusion_indicators(events)
        + detect_command_injection_indicators(events)
        + detect_directory_enumeration_indicators(events)
        + detect_sensitive_endpoint_probing(events)
        + detect_suspicious_http_method_usage(events)
    )


class Priority2BatchThreeTests(unittest.TestCase):
    def test_web007_marks_unusual_and_nonexistent_path_classes(self):
        events = [
            web(1, path_class="unusual"),
            web(2, path_class="nonexistent"),
            web(3, path_class="known"),
            web(4, path_class="restricted"),
        ]
        alerts = detect_directory_enumeration_indicators(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({alert["path_class"] for alert in alerts}, {"unusual", "nonexistent"})
        self.assertTrue(all(alert["rule_id"] == "WEB-007" for alert in alerts))

    def test_web008_requires_restricted_class_and_sensitive_endpoint(self):
        events = [
            web(10, endpoint_class="admin_console", path_class="restricted"),
            web(11, endpoint_class="finance", path_class="restricted"),
            web(12, endpoint_class="home", path_class="restricted"),
            web(13, endpoint_class="admin_console", path_class="known"),
        ]
        alerts = detect_sensitive_endpoint_probing(events)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(alert["rule_id"] == "WEB-008" for alert in alerts))

    def test_web009_uses_explicit_version_one_endpoint_method_policy(self):
        events = [
            web(20, endpoint_class="results", http_method="POST"),
            web(21, endpoint_class="login", http_method="POST"),
            web(22, endpoint_class="download", http_method="TRACE"),
            web(23, endpoint_class="unknown", http_method="TRACE"),
            web(24, endpoint_class="home", http_method="HEAD"),
        ]
        alerts = detect_suspicious_http_method_usage(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({alert["http_method"] for alert in alerts}, {"POST", "TRACE"})
        self.assertTrue(all(alert["method_policy_version"] == 1 for alert in alerts))

    def test_alert_contract_rejects_tampered_batch_three_metadata(self):
        alerts = all_alerts([
            web(30, path_class="unusual"),
            web(31, endpoint_class="admin_console", path_class="restricted"),
            web(32, endpoint_class="results", http_method="DELETE"),
        ])
        for alert in alerts:
            validate_priority2_alert(alert["rule_id"], alert)
        directory = next(alert for alert in alerts if alert["rule_id"] == "WEB-007")
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("WEB-007", dict(directory, path_class=["unusual"]))
        method = next(alert for alert in alerts if alert["rule_id"] == "WEB-009")
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("WEB-009", dict(method, http_method=["DELETE"]))

    def test_independent_replay_verifies_all_nine_web_rules(self):
        events = [
            web(40, pattern_codes=["sqli", "xss", "path_traversal", "file_inclusion", "command_injection"]),
            web(41, origin_class="cross_site", csrf_decision="failed"),
            web(42, path_class="unusual"),
            web(43, endpoint_class="finance", path_class="restricted"),
            web(44, endpoint_class="results", http_method="POST"),
        ]
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))
        self.assertEqual(
            {alert["rule_id"] for alert in result["verified_alerts"]},
            {f"WEB-{n:03d}" for n in range(1, 10)},
        )

    def test_replay_rejects_missing_or_tampered_batch_three_alerts(self):
        events = [web(50, path_class="nonexistent")]
        alerts = all_alerts(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(alerts[0], path_class="known")]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, changed)

    def test_all_nine_detectors_reject_malformed_whole_batches(self):
        valid = web(60)
        invalid = dict(web(61), event_version=2)
        detectors = (
            detect_sql_injection_indicators, detect_xss_indicators,
            detect_csrf_indicators, detect_path_traversal_indicators,
            detect_file_inclusion_indicators, detect_command_injection_indicators,
            detect_directory_enumeration_indicators, detect_sensitive_endpoint_probing,
            detect_suspicious_http_method_usage,
        )
        for detector in detectors:
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_all_nine_detectors_are_input_order_deterministic(self):
        events = [
            web(70, path_class="unusual"),
            web(71, endpoint_class="admin_console", path_class="restricted"),
            web(72, endpoint_class="results", http_method="DELETE"),
        ]
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))


if __name__ == "__main__":
    unittest.main()
