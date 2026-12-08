"""Synthetic tests for Priority 2 batch 5: API-003 through API-005."""

import unittest
from datetime import datetime, timedelta, timezone

from app.priority2_detections import (
    detect_sql_injection_indicators, detect_xss_indicators, detect_csrf_indicators,
    detect_path_traversal_indicators, detect_file_inclusion_indicators,
    detect_command_injection_indicators, detect_directory_enumeration_indicators,
    detect_sensitive_endpoint_probing, detect_suspicious_http_method_usage,
    detect_malformed_request_anomalies, detect_excessive_api_requests,
    detect_api_endpoint_enumeration, detect_api_authorization_denial_burst,
    detect_synthetic_token_reference_reuse, detect_api_role_privilege_violations,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

BASE = datetime(2026, 9, 5, 9, 0, 0, tzinfo=timezone.utc)
API_ENDPOINTS = (
    "profile_read", "enrolment_read", "results_read", "finance_read",
    "account_update", "admin_role", "data_export", "unknown",
)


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
        + detect_api_authorization_denial_burst(events)
        + detect_synthetic_token_reference_reuse(events)
        + detect_api_role_privilege_violations(events)
    )


class Priority2BatchFiveTests(unittest.TestCase):
    def test_api003_requires_repeated_denied_authorization_decisions(self):
        events = [
            api(1 + i, seconds, authorization_decision="denied")
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ]
        alerts = detect_api_authorization_denial_burst(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-003")
        self.assertEqual(alerts[0]["count"], 5)
        self.assertEqual(detect_api_authorization_denial_burst([
            *events[:4], api(10, 301, authorization_decision="denied"),
        ]), [])
        allowed = [api(11 + i, i, authorization_decision="allowed") for i in range(5)]
        self.assertEqual(detect_api_authorization_denial_burst(allowed), [])

    def test_api003_separates_account_and_source_groups(self):
        first = [api(20 + i, i, authorization_decision="denied") for i in range(3)]
        second = [
            api(30 + i, i, username="fictional_user_03",
                authorization_decision="denied")
            for i in range(2)
        ]
        self.assertEqual(detect_api_authorization_denial_burst(first + second), [])

    def test_api004_flags_synthetic_token_reference_across_accounts(self):
        token = "SIMTOKEN-shared0001"
        events = [
            api(40, 0, token_ref=token, username="fictional_user_01"),
            api(41, 100, token_ref=token, username="fictional_user_02"),
        ]
        alerts = detect_synthetic_token_reference_reuse(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-004")
        self.assertEqual(alerts[0]["distinct_username_count"], 2)
        self.assertEqual(alerts[0]["distinct_source_count"], 1)
        self.assertEqual(alerts[0]["usernames"], ["fictional_user_01", "fictional_user_02"])

    def test_api004_requires_three_sources_when_only_one_account_is_seen(self):
        token = "SIMTOKEN-shared0002"
        events = [
            api(50, 0, token_ref=token, simulated_source_id="sim_src_01"),
            api(51, 100, token_ref=token, simulated_source_id="sim_src_02"),
        ]
        self.assertEqual(detect_synthetic_token_reference_reuse(events), [])
        events.append(api(52, 200, token_ref=token, simulated_source_id="sim_src_03"))
        alerts = detect_synthetic_token_reference_reuse(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["distinct_source_count"], 3)

    def test_api004_does_not_flag_one_account_one_source_token_reuse(self):
        token = "SIMTOKEN-shared0003"
        events = [api(60 + i, i * 10, token_ref=token) for i in range(5)]
        self.assertEqual(detect_synthetic_token_reference_reuse(events), [])

    def test_api005_uses_explicit_versioned_role_endpoint_policy(self):
        events = [
            api(70, 0, actor_role="student", endpoint_class="admin_role",
                authorization_decision="denied"),
            api(71, 1, actor_role="student", endpoint_class="results_read",
                authorization_decision="allowed"),
            api(72, 2, actor_role="staff", endpoint_class="finance_read",
                authorization_decision="allowed"),
            api(73, 3, actor_role="administrator", endpoint_class="admin_role",
                authorization_decision="allowed"),
            api(74, 4, actor_role="student", endpoint_class="data_export",
                authorization_decision="allowed"),
        ]
        alerts = detect_api_role_privilege_violations(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({alert["rule_id"] for alert in alerts}, {"API-005"})
        self.assertEqual({alert["endpoint_class"] for alert in alerts}, {"admin_role", "data_export"})
        self.assertEqual({alert["authorization_decision"] for alert in alerts}, {"denied", "allowed"})
        for alert in alerts:
            validate_priority2_alert("API-005", alert)

    def test_api_alert_contract_rejects_tampered_batch_five_metadata(self):
        denied = [api(80 + i, i, authorization_decision="denied") for i in range(5)]
        alert3 = detect_api_authorization_denial_burst(denied)[0]
        validate_priority2_alert("API-003", alert3)
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("API-003", dict(alert3, simulated_source_id=["sim_src_02"]))
        reused = [
            api(90, 0, token_ref="SIMTOKEN-shared0004", username="fictional_user_01"),
            api(91, 1, token_ref="SIMTOKEN-shared0004", username="fictional_user_02"),
        ]
        alert4 = detect_synthetic_token_reference_reuse(reused)[0]
        validate_priority2_alert("API-004", alert4)
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("API-004", dict(alert4, usernames=["not-an-account"]))
        alert5 = detect_api_role_privilege_violations([
            api(92, 0, actor_role="student", endpoint_class="admin_role"),
        ])[0]
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("API-005", dict(alert5, actor_role=["student"]))

    def test_independent_replay_verifies_all_fifteen_implemented_rules(self):
        events = [
            web(100, pattern_codes=[
                "sqli", "xss", "path_traversal", "file_inclusion", "command_injection",
            ], path_class="unusual", endpoint_class="results", http_method="POST",
               request_shape="malformed", response_class="unexpected"),
            web(101, endpoint_class="finance", path_class="restricted"),
            web(102, origin_class="cross_site", csrf_decision="failed"),
        ]
        for i in range(20):
            events.append(api(
                200 + i, 0 if i == 0 else (60 if i == 19 else i * 3),
                endpoint_class=API_ENDPOINTS[i % 5],
                authorization_decision="denied" if i < 5 else "allowed",
            ))
        shared = "SIMTOKEN-shared0005"
        events.extend([
            api(230, 100, token_ref=shared, username="fictional_user_02"),
            api(231, 101, token_ref=shared, username="fictional_user_03"),
            api(232, 102, actor_role="student", endpoint_class="admin_role",
                authorization_decision="denied"),
        ])
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))
        self.assertEqual(
            {alert["rule_id"] for alert in result["verified_alerts"]},
            {f"WEB-{n:03d}" for n in range(1, 11)}
            | {f"API-{n:03d}" for n in range(1, 6)},
        )

    def test_independent_replay_rejects_missing_and_tampered_api_evidence(self):
        events = [
            api(300, 0, token_ref="SIMTOKEN-shared0006", username="fictional_user_01"),
            api(301, 1, token_ref="SIMTOKEN-shared0006", username="fictional_user_02"),
        ]
        alerts = detect_synthetic_token_reference_reuse(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(alerts[0], distinct_username_count=1)]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, changed)

    def test_all_fifteen_detectors_reject_malformed_whole_batches(self):
        valid = web(400)
        invalid = dict(api(401), event_version=2)
        detectors = (
            detect_sql_injection_indicators, detect_xss_indicators,
            detect_csrf_indicators, detect_path_traversal_indicators,
            detect_file_inclusion_indicators, detect_command_injection_indicators,
            detect_directory_enumeration_indicators, detect_sensitive_endpoint_probing,
            detect_suspicious_http_method_usage, detect_malformed_request_anomalies,
            detect_excessive_api_requests, detect_api_endpoint_enumeration,
            detect_api_authorization_denial_burst, detect_synthetic_token_reference_reuse,
            detect_api_role_privilege_violations,
        )
        for detector in detectors:
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_api_results_are_deterministic_for_reversed_input(self):
        events = [
            api(500, 0, token_ref="SIMTOKEN-shared0007", username="fictional_user_01"),
            api(501, 10, token_ref="SIMTOKEN-shared0007", username="fictional_user_02"),
        ]
        self.assertEqual(
            detect_synthetic_token_reference_reuse(events),
            detect_synthetic_token_reference_reuse(list(reversed(events))),
        )


if __name__ == "__main__":
    unittest.main()
