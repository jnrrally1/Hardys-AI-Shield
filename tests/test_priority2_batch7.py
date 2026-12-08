"""Synthetic tests for Priority 2 batch 7: API-009, API-010 and DATA-001."""

import unittest
from datetime import datetime, timedelta, timezone

from app.priority2_detections import (
    detect_api_rate_limit_violations,
    detect_api_authentication_bypass_indicators,
    detect_excessive_data_record_access,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

BASE = datetime(2026, 9, 7, 9, 0, 0, tzinfo=timezone.utc)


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


def data_event(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "data_access_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "operation_ref": f"SIMREF-data{number:05d}",
        "data_flow_ref": f"SIMREF-flow{number:05d}",
        "operation_type": "read",
        "record_category": "results",
        "record_count": 400,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "sensitivity": "normal",
        **changes,
    }


def all_alerts(events):
    return (
        detect_api_rate_limit_violations(events)
        + detect_api_authentication_bypass_indicators(events)
        + detect_excessive_data_record_access(events)
    )


class Priority2BatchSevenTests(unittest.TestCase):
    def test_api009_requires_five_explicit_limited_decisions_inclusive_window(self):
        events = [
            api(1 + i, seconds, rate_limit_decision="limited")
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ]
        alerts = detect_api_rate_limit_violations(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-009")
        self.assertEqual(alerts[0]["count"], 5)
        validate_priority2_alert("API-009", alerts[0])
        self.assertEqual(detect_api_rate_limit_violations(events[:4]), [])

    def test_api009_separates_account_and_source_groups(self):
        events = [
            api(20 + i, i, rate_limit_decision="limited")
            for i in range(3)
        ]
        events += [
            api(30 + i, i, username="fictional_user_02",
                rate_limit_decision="limited")
            for i in range(2)
        ]
        self.assertEqual(detect_api_rate_limit_violations(events), [])

    def test_api010_requires_authentication_failure_and_allowed_authorization(self):
        events = [
            api(40, 0, authentication_decision="missing", authorization_decision="allowed"),
            api(41, 1, authentication_decision="invalid", authorization_decision="allowed"),
            api(42, 2, authentication_decision="invalid", authorization_decision="denied"),
            api(43, 3, authentication_decision="valid", authorization_decision="allowed"),
        ]
        alerts = detect_api_authentication_bypass_indicators(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(
            {a["authentication_decision"] for a in alerts}, {"missing", "invalid"}
        )
        for alert in alerts:
            validate_priority2_alert("API-010", alert)

    def test_data001_sums_allowed_reads_by_account_source_and_category(self):
        events = [
            data_event(50, 0, record_count=400),
            data_event(51, 150, record_count=300),
            data_event(52, 300, record_count=300),
        ]
        alerts = detect_excessive_data_record_access(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-001")
        self.assertEqual(alerts[0]["record_count_total"], 1000)
        self.assertEqual(alerts[0]["count"], 3)
        validate_priority2_alert("DATA-001", alerts[0])

    def test_data001_excludes_denied_non_read_and_other_categories(self):
        events = [
            data_event(60, 0, record_count=600),
            data_event(61, 1, record_count=600, authorization_decision="denied"),
            data_event(62, 2, record_count=600, operation_type="update"),
            data_event(63, 3, record_count=600, record_category="finance"),
        ]
        self.assertEqual(detect_excessive_data_record_access(events), [])

    def test_data001_uses_inclusive_window_and_separates_sources(self):
        events = [
            data_event(70, 0, record_count=500),
            data_event(71, 300, record_count=500),
            data_event(72, 0, record_count=900, simulated_source_id="sim_src_02"),
        ]
        alerts = detect_excessive_data_record_access(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["simulated_source_id"], "sim_src_01")
        self.assertEqual(alerts[0]["record_count_total"], 1000)

    def test_independent_replay_verifies_all_three_batch_seven_rules(self):
        events = [
            api(80 + i, seconds, rate_limit_decision="limited")
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ]
        events.append(api(
            90, 301, authentication_decision="missing",
            authorization_decision="allowed",
        ))
        events.extend([
            data_event(91, 0, record_count=400),
            data_event(92, 150, record_count=300),
            data_event(93, 300, record_count=300),
        ])
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 3)
        self.assertEqual(
            {a["rule_id"] for a in result["verified_alerts"]},
            {"API-009", "API-010", "DATA-001"},
        )

    def test_independent_replay_rejects_tampered_and_missing_evidence(self):
        events = [
            data_event(100, 0, record_count=500),
            data_event(101, 100, record_count=500),
        ]
        alerts = detect_excessive_data_record_access(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(alerts[0], record_count_total=999)]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, changed)

    def test_invalid_thresholds_and_malformed_batches_are_rejected(self):
        valid = api(110)
        invalid = dict(api(111), simulated=False)
        for detector in (
            detect_api_rate_limit_violations,
            detect_api_authentication_bypass_indicators,
            detect_excessive_data_record_access,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])
        with self.assertRaises(ValueError):
            detect_api_rate_limit_violations([valid], minimum_limited=True)
        with self.assertRaises(ValueError):
            detect_excessive_data_record_access([data_event(112)], minimum_record_count=True)

    def test_results_are_deterministic_for_reversed_input(self):
        events = [
            data_event(120, 0, record_count=400),
            data_event(121, 100, record_count=300),
            data_event(122, 200, record_count=300),
        ]
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))


if __name__ == "__main__":
    unittest.main()
