"""Synthetic tests for Priority 2 batch 4: WEB-010, API-001 and API-002."""

import unittest
from datetime import datetime, timedelta, timezone

from app.priority2_detections import (
    detect_sql_injection_indicators, detect_xss_indicators, detect_csrf_indicators,
    detect_path_traversal_indicators, detect_file_inclusion_indicators,
    detect_command_injection_indicators, detect_directory_enumeration_indicators,
    detect_sensitive_endpoint_probing, detect_suspicious_http_method_usage,
    detect_malformed_request_anomalies, detect_excessive_api_requests,
    detect_api_endpoint_enumeration,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

BASE = datetime(2026, 9, 4, 9, 0, 0, tzinfo=timezone.utc)
API_ENDPOINTS = (
    "profile_read", "enrolment_read", "results_read", "finance_read",
    "account_update", "admin_role", "data_export", "unknown",
)


def web(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "web_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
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


def api(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "api_request_observed",
        "username": "fictional_user_02",
        "simulated_source_id": "sim_src_02",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "request_ref": f"SIMREF-api{number:05d}",
        "endpoint_class": "profile_read",
        "token_ref": f"SIMTOKEN-token{number:04d}",
        "target_username": "fictional_user_02",
        "actor_role": "student",
        "authentication_decision": "valid",
        "authorization_decision": "allowed",
        "rate_limit_decision": "within_limit",
        "parameter_profile": "expected",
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
        + detect_malformed_request_anomalies(events)
        + detect_excessive_api_requests(events)
        + detect_api_endpoint_enumeration(events)
    )


class Priority2BatchFourTests(unittest.TestCase):
    def test_web010_detects_malformed_shape_or_unexpected_response(self):
        events = [
            web(1, request_shape="malformed"),
            web(2, response_class="unexpected_shape"),
            web(3, response_class="unexpected"),
            web(4),
        ]
        alerts = detect_malformed_request_anomalies(events)
        self.assertEqual(len(alerts), 3)
        self.assertTrue(all(alert["rule_id"] == "WEB-010" for alert in alerts))
        for alert in alerts:
            validate_priority2_alert("WEB-010", alert)

    def test_api001_counts_requests_per_account_and_source_with_inclusive_boundary(self):
        times = [0] + [3 * i for i in range(1, 19)] + [60]
        events = [api(100 + i, seconds) for i, seconds in enumerate(times)]
        alerts = detect_excessive_api_requests(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-001")
        self.assertEqual(alerts[0]["count"], 20)
        self.assertEqual(alerts[0]["time_window_seconds"], 60)
        self.assertEqual(detect_excessive_api_requests(events[:-1] + [
            api(199, 61),
        ]), [])

    def test_api001_separates_distinct_source_groups(self):
        first = [api(200 + i, i, simulated_source_id="sim_src_01") for i in range(10)]
        second = [api(220 + i, i, simulated_source_id="sim_src_03") for i in range(10)]
        self.assertEqual(detect_excessive_api_requests(first + second), [])

    def test_api002_counts_distinct_endpoint_classes_inclusive_window(self):
        events = [
            api(300 + i, seconds, endpoint_class=endpoint)
            for i, (seconds, endpoint) in enumerate(zip(
                (0, 75, 150, 225, 300), API_ENDPOINTS[:5],
            ))
        ]
        alerts = detect_api_endpoint_enumeration(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-002")
        self.assertEqual(alerts[0]["distinct_endpoint_count"], 5)
        self.assertEqual(alerts[0]["endpoint_classes"], sorted(API_ENDPOINTS[:5]))
        self.assertEqual(detect_api_endpoint_enumeration([
            api(310 + i, i * 50, endpoint_class="profile_read") for i in range(5)
        ]), [])

    def test_api002_separates_account_source_groups(self):
        first = [api(320 + i, i, endpoint_class=endpoint)
                 for i, endpoint in enumerate(API_ENDPOINTS[:4])]
        second = [api(330 + i, i, endpoint_class=endpoint, simulated_source_id="sim_src_03")
                  for i, endpoint in enumerate(API_ENDPOINTS[4:])]
        self.assertEqual(detect_api_endpoint_enumeration(first + second), [])

    def test_api_thresholds_reject_boolean_and_invalid_values(self):
        events = [api(340)]
        with self.assertRaises(ValueError):
            detect_excessive_api_requests(events, minimum_requests=True)
        with self.assertRaises(ValueError):
            detect_excessive_api_requests(events, time_window_seconds=0)
        with self.assertRaises(ValueError):
            detect_api_endpoint_enumeration(events, minimum_endpoints=True)
        with self.assertRaises(ValueError):
            detect_api_endpoint_enumeration(events, time_window_seconds=3601)

    def test_api_alert_contract_rejects_tampered_aggregate_metadata(self):
        requests = [api(400 + i, i * 3) for i in range(20)]
        alert = detect_excessive_api_requests(requests)[0]
        validate_priority2_alert("API-001", alert)
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("API-001", dict(alert, count=19))
        endpoints = [api(430 + i, i * 60, endpoint_class=endpoint)
                     for i, endpoint in enumerate(API_ENDPOINTS[:5])]
        alert2 = detect_api_endpoint_enumeration(endpoints)[0]
        validate_priority2_alert("API-002", alert2)
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("API-002", dict(alert2, endpoint_classes=["unknown"]))

    def test_independent_replay_verifies_all_twelve_implemented_rules(self):
        events = [
            web(500, pattern_codes=[
                "sqli", "xss", "path_traversal", "file_inclusion", "command_injection",
            ], path_class="unusual", endpoint_class="results", http_method="POST",
               request_shape="malformed", response_class="unexpected"),
            web(501, endpoint_class="finance", path_class="restricted"),
            web(502, origin_class="cross_site", csrf_decision="failed"),
        ]
        for i in range(20):
            endpoint = API_ENDPOINTS[i % 5]
            seconds = 0 if i == 0 else (60 if i == 19 else i * 3)
            events.append(api(600 + i, seconds, endpoint_class=endpoint, actor_role="administrator"))
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))
        self.assertEqual(
            {alert["rule_id"] for alert in result["verified_alerts"]},
            {f"WEB-{n:03d}" for n in range(1, 11)} | {"API-001", "API-002"},
        )

    def test_independent_replay_rejects_missing_and_tampered_api_evidence(self):
        events = [api(700 + i, i) for i in range(20)]
        alerts = detect_excessive_api_requests(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(alerts[0], minimum_count=2)]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, changed)

    def test_all_twelve_detectors_reject_malformed_whole_batches(self):
        valid = web(800)
        invalid = dict(api(801), event_version=2)
        detectors = (
            detect_sql_injection_indicators, detect_xss_indicators,
            detect_csrf_indicators, detect_path_traversal_indicators,
            detect_file_inclusion_indicators, detect_command_injection_indicators,
            detect_directory_enumeration_indicators, detect_sensitive_endpoint_probing,
            detect_suspicious_http_method_usage, detect_malformed_request_anomalies,
            detect_excessive_api_requests, detect_api_endpoint_enumeration,
        )
        for detector in detectors:
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_api_results_are_deterministic_for_reversed_input(self):
        events = [api(900 + i, i * 3) for i in range(20)]
        self.assertEqual(
            detect_excessive_api_requests(events),
            detect_excessive_api_requests(list(reversed(events))),
        )
        endpoints = [api(930 + i, i * 60, endpoint_class=endpoint)
                     for i, endpoint in enumerate(API_ENDPOINTS[:5])]
        self.assertEqual(
            detect_api_endpoint_enumeration(endpoints),
            detect_api_endpoint_enumeration(list(reversed(endpoints))),
        )


if __name__ == "__main__":
    unittest.main()
