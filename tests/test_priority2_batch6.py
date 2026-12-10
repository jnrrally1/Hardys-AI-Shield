"""Synthetic tests for Priority 2 batch 6: API-006 through API-008."""

import unittest
from datetime import datetime, timedelta, timezone

from app.priority2_detections import (
    detect_api_parameter_manipulation_anomalies,
    detect_api_response_anomalies,
    detect_api_account_switching,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

BASE = datetime(2026, 9, 6, 9, 0, 0, tzinfo=timezone.utc)


def api(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "api_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "request_ref": f"SIMREF-api{number:05d}",
        "endpoint_class": "profile_read",
        "token_ref": f"SIMTOKEN-token{number:04d}",
        "target_username": "fictional_user_01",
        "actor_role": "administrator",
        "authentication_decision": "valid",
        "authorization_decision": "allowed",
        "rate_limit_decision": "within_limit",
        "parameter_profile": "expected",
        "response_class": "success",
        **changes,
    }


def all_alerts(events):
    return (
        detect_api_parameter_manipulation_anomalies(events)
        + detect_api_response_anomalies(events)
        + detect_api_account_switching(events)
    )


class Priority2BatchSixTests(unittest.TestCase):
    def test_api006_flags_only_unexpected_or_malformed_parameter_profiles(self):
        events = [
            api(1, 0, parameter_profile="modified"),
            api(2, 1, parameter_profile="unexpected"),
            api(3, 2, parameter_profile="malformed"),
        ]
        alerts = detect_api_parameter_manipulation_anomalies(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({a["parameter_profile"] for a in alerts}, {"unexpected", "malformed"})
        for alert in alerts:
            validate_priority2_alert("API-006", alert)

    def test_api007_flags_server_error_and_unexpected_response_shapes(self):
        events = [
            api(10, 0, response_class="success"),
            api(11, 1, response_class="server_error"),
            api(12, 2, response_class="unexpected_shape"),
            api(13, 3, response_class="unexpected"),
        ]
        alerts = detect_api_response_anomalies(events)
        self.assertEqual(len(alerts), 3)
        self.assertEqual(
            {a["response_class"] for a in alerts},
            {"server_error", "unexpected_shape", "unexpected"},
        )
        for alert in alerts:
            validate_priority2_alert("API-007", alert)

    def test_api008_requires_three_distinct_target_accounts_from_one_source(self):
        events = [
            api(20, 0, target_username="fictional_user_01"),
            api(21, 10, target_username="fictional_user_02"),
        ]
        self.assertEqual(detect_api_account_switching(events), [])
        events.append(api(22, 20, target_username="fictional_user_03"))
        alerts = detect_api_account_switching(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-008")
        self.assertEqual(alerts[0]["distinct_target_count"], 3)
        self.assertEqual(
            alerts[0]["target_usernames"],
            ["fictional_user_01", "fictional_user_02", "fictional_user_03"],
        )
        validate_priority2_alert("API-008", alerts[0])

    def test_api008_separates_sources_and_uses_inclusive_window(self):
        events = [
            api(30, 0, target_username="fictional_user_01", simulated_source_id="sim_src_01"),
            api(31, 100, target_username="fictional_user_02", simulated_source_id="sim_src_01"),
            api(32, 300, target_username="fictional_user_03", simulated_source_id="sim_src_01"),
            api(33, 0, target_username="fictional_user_04", simulated_source_id="sim_src_02"),
        ]
        alerts = detect_api_account_switching(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["simulated_source_id"], "sim_src_01")
        self.assertEqual(alerts[0]["count"], 3)

    def test_independent_replay_verifies_all_three_batch_six_rules(self):
        events = [
            api(40, 0, target_username="fictional_user_01",
                parameter_profile="unexpected", response_class="server_error"),
            api(41, 10, target_username="fictional_user_02",
                parameter_profile="malformed", response_class="unexpected_shape"),
            api(42, 20, target_username="fictional_user_03"),
        ]
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 5)
        self.assertEqual(
            {a["rule_id"] for a in result["verified_alerts"]},
            {"API-006", "API-007", "API-008"},
        )

    def test_independent_replay_rejects_missing_or_tampered_batch_six_evidence(self):
        events = [
            api(50, 0, target_username="fictional_user_01", parameter_profile="unexpected"),
            api(51, 10, target_username="fictional_user_02"),
            api(52, 20, target_username="fictional_user_03"),
        ]
        alerts = all_alerts(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(a) for a in alerts]
        changed[0]["parameter_profile"] = "expected"
        with self.assertRaises((Priority2EvidenceError, Priority2ContractError)):
            verify_priority2_batch1_alerts(events, changed)

    def test_thresholds_reject_boolean_and_out_of_range_values(self):
        events = [api(60)]
        with self.assertRaises(ValueError):
            detect_api_account_switching(events, minimum_targets=True)
        with self.assertRaises(ValueError):
            detect_api_account_switching(events, minimum_targets=6)
        with self.assertRaises(ValueError):
            detect_api_account_switching(events, time_window_seconds=0)

    def test_all_three_detectors_reject_malformed_whole_batch(self):
        valid = api(70)
        invalid = dict(api(71), simulated=False)
        for detector in (
            detect_api_parameter_manipulation_anomalies,
            detect_api_response_anomalies,
            detect_api_account_switching,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_results_are_deterministic_for_reversed_input(self):
        events = [
            api(80, 0, target_username="fictional_user_01", parameter_profile="unexpected"),
            api(81, 10, target_username="fictional_user_02"),
            api(82, 20, target_username="fictional_user_03"),
        ]
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))


if __name__ == "__main__":
    unittest.main()
