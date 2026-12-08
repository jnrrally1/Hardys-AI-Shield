"""Synthetic tests for Priority 2 web indicator rules WEB-004 through WEB-006."""

import unittest
from datetime import datetime, timezone

from app.priority2_detections import (
    detect_path_traversal_indicators, detect_file_inclusion_indicators,
    detect_command_injection_indicators, detect_sql_injection_indicators,
    detect_xss_indicators, detect_csrf_indicators,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

TS = datetime(2026, 9, 2, 9, 0, 0, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def web(number, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "web_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": TS,
        "simulated": True,
        "request_ref": f"SIMREF-batch{number:04d}",
        "endpoint_class": "download",
        "http_method": "GET",
        "path_class": "known",
        "pattern_codes": [],
        "origin_class": "same_site",
        "csrf_decision": "not_applicable",
        "request_shape": "well_formed",
        "response_class": "denied",
        **changes,
    }


def all_web_alerts(events):
    return (
        detect_sql_injection_indicators(events)
        + detect_xss_indicators(events)
        + detect_csrf_indicators(events)
        + detect_path_traversal_indicators(events)
        + detect_file_inclusion_indicators(events)
        + detect_command_injection_indicators(events)
    )


class Priority2BatchTwoTests(unittest.TestCase):
    def test_web004_path_traversal_is_only_a_preclassified_indicator(self):
        events = [
            web(1, pattern_codes=["path_traversal"]),
            web(2, pattern_codes=["sqli"]),
            web(3, pattern_codes=["path_traversal", "malformed"]),
        ]
        alerts = detect_path_traversal_indicators(events)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(alert["rule_id"] == "WEB-004" for alert in alerts))
        self.assertEqual(alerts[0]["pattern_code"], "path_traversal")

    def test_web005_file_inclusion_is_only_a_preclassified_indicator(self):
        events = [
            web(10, pattern_codes=["file_inclusion"]),
            web(11, pattern_codes=[]),
            web(12, pattern_codes=["file_inclusion", "xss"]),
        ]
        alerts = detect_file_inclusion_indicators(events)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(alert["rule_id"] == "WEB-005" for alert in alerts))

    def test_web006_command_injection_is_only_a_preclassified_indicator(self):
        events = [
            web(20, pattern_codes=["command_injection"]),
            web(21, pattern_codes=["malformed"]),
            web(22, pattern_codes=["command_injection", "path_traversal"]),
        ]
        alerts = detect_command_injection_indicators(events)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(alert["rule_id"] == "WEB-006" for alert in alerts))

    def test_multiple_pattern_codes_create_separate_rule_findings(self):
        event = web(30, pattern_codes=[
            "sqli", "xss", "path_traversal", "file_inclusion",
        ])
        alerts = all_web_alerts([event])
        self.assertEqual(
            {alert["rule_id"] for alert in alerts},
            {"WEB-001", "WEB-002", "WEB-004", "WEB-005"},
        )
        for alert in alerts:
            validate_priority2_alert(alert["rule_id"], alert)

    def test_all_six_web_detectors_are_deterministic(self):
        events = [
            web(40, pattern_codes=["path_traversal", "command_injection"]),
            web(41, pattern_codes=["file_inclusion", "xss"]),
            web(42, pattern_codes=["sqli"]),
        ]
        self.assertEqual(all_web_alerts(events), all_web_alerts(list(reversed(events))))

    def test_all_six_web_detectors_reject_malformed_whole_batches(self):
        valid = web(50, pattern_codes=["path_traversal"])
        invalid = dict(web(51), event_version=2)
        for detector in (
            detect_sql_injection_indicators, detect_xss_indicators,
            detect_csrf_indicators, detect_path_traversal_indicators,
            detect_file_inclusion_indicators, detect_command_injection_indicators,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_independent_replay_verifies_all_six_web_rules(self):
        events = [
            web(60, pattern_codes=["sqli", "xss", "path_traversal"]),
            web(61, pattern_codes=["file_inclusion", "command_injection"]),
            web(62, origin_class="cross_site", csrf_decision="failed"),
        ]
        alerts = all_web_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))
        self.assertEqual(
            {alert["rule_id"] for alert in result["verified_alerts"]},
            {"WEB-001", "WEB-002", "WEB-003", "WEB-004", "WEB-005", "WEB-006"},
        )

    def test_independent_replay_rejects_missing_and_tampered_batch_two_findings(self):
        events = [web(70, pattern_codes=["path_traversal"])]
        alerts = all_web_alerts(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(alerts[0], pattern_code="file_inclusion")]
        with self.assertRaises((Priority2EvidenceError, Priority2ContractError)):
            verify_priority2_batch1_alerts(events, changed)


if __name__ == "__main__":
    unittest.main()
