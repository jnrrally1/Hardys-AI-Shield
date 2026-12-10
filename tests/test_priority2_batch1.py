"""Synthetic tests for the first three Priority 2 web indicators and replay verifier."""

import unittest
from datetime import datetime, timezone

from app.event_contract_v3 import normalize_v3_events
from app.priority2_detections import (
    detect_sql_injection_indicators, detect_xss_indicators, detect_csrf_indicators,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)

TS = datetime(2026, 9, 1, 9, 0, 0, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def web(number, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "web_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": TS,
        "simulated": True,
        "request_ref": f"SIMREF-request{number:03d}",
        "endpoint_class": "login",
        "http_method": "POST",
        "path_class": "known",
        "pattern_codes": [],
        "origin_class": "same_site",
        "csrf_decision": "passed",
        "request_shape": "well_formed",
        "response_class": "denied",
        **changes,
    }


def all_alerts(events):
    return (
        detect_sql_injection_indicators(events)
        + detect_xss_indicators(events)
        + detect_csrf_indicators(events)
    )


class Priority2BatchOneTests(unittest.TestCase):
    def test_web001_and_web002_are_driven_only_by_preclassified_codes(self):
        events = [
            web(1, pattern_codes=["sqli"]),
            web(2, pattern_codes=["xss"]),
            web(3, pattern_codes=["sqli", "xss"]),
            web(4, pattern_codes=[]),
        ]
        self.assertEqual(len(detect_sql_injection_indicators(events)), 2)
        self.assertEqual(len(detect_xss_indicators(events)), 2)

    def test_web003_requires_suspicious_origin_and_failed_or_missing_csrf(self):
        events = [
            web(10, origin_class="cross_site", csrf_decision="failed"),
            web(11, origin_class="missing", csrf_decision="missing"),
            web(12, origin_class="cross_site", csrf_decision="passed"),
            web(13, origin_class="same_site", csrf_decision="failed"),
        ]
        self.assertEqual(len(detect_csrf_indicators(events)), 2)

    def test_input_order_does_not_change_alerts(self):
        events = [web(20, pattern_codes=["sqli"]), web(21, pattern_codes=["xss"])]
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))

    def test_all_detectors_reject_malformed_or_mixed_v3_batches(self):
        valid = web(30)
        invalid = dict(web(31), event_version=2)
        for detector in (
            detect_sql_injection_indicators, detect_xss_indicators, detect_csrf_indicators,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_contract_rejects_tampered_pattern_and_unknown_fields(self):
        alert = detect_sql_injection_indicators([web(40, pattern_codes=["sqli"])])[0]
        validate_priority2_alert("WEB-001", alert)
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("WEB-001", dict(alert, pattern_code="xss"))
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("WEB-001", dict(alert, extra="not allowed"))


class Priority2BatchOneEvidenceTests(unittest.TestCase):
    def test_independent_replay_accepts_all_first_batch_detector_outputs(self):
        events = [
            web(50, pattern_codes=["sqli", "xss"]),
            web(51, origin_class="cross_site", csrf_decision="failed"),
            web(52, pattern_codes=["xss"], origin_class="missing", csrf_decision="missing"),
        ]
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))

    def test_replay_rejects_missing_extra_and_tampered_alerts(self):
        events = [web(60, pattern_codes=["sqli"])]
        alerts = all_alerts(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, alerts + alerts)
        changed = [dict(alerts[0], message="tampered")]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, changed)

    def test_quiet_batch_verifies_only_with_empty_alert_list(self):
        events = [web(70)]
        result = verify_priority2_batch1_alerts(events, [])
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 0)


if __name__ == "__main__":
    unittest.main()
