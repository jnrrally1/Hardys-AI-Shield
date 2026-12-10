"""Synthetic tests for the versioned Priority 1 v2 evidence contract."""

import unittest
from datetime import datetime, timedelta, timezone

from app.additional_v2_contract import (
    CONTRACT_VERSION, RULES, AdditionalV2ContractError,
    validate_v2_alert, validate_v2_configuration,
)
from app.additional_v2_detections import (
    detect_concurrent_sessions, detect_expired_session_activity,
    detect_session_churn, detect_denied_privilege_change_attempts,
    detect_role_change_then_restricted_access, detect_privileged_action_anomalies,
)
from app.additional_v2_evidence_verifier import (
    AdditionalV2EvidenceError, verify_additional_v2_alerts,
)

BASE = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)


def event(n, event_type, seconds=0, **fields):
    common = {
        "event_id": f"SIM-{n:032x}-0001",
        "event_version": 2,
        "event_type": event_type,
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }
    return {**common, **fields}


def session(n, ref, event_type, seconds):
    return event(n, event_type, seconds, session_ref=ref)


def baseline():
    return {
        "baseline_version": 1,
        "allowed_actions": {
            "student": ["configuration_read"],
            "staff": ["configuration_read", "account_unlock"],
            "support": ["configuration_read", "account_unlock"],
            "administrator": ["configuration_read", "account_unlock", "role_assignment", "permission_update"],
        },
    }


def configuration():
    return {
        "SESSION-001": {"maximum_active_sessions": 2},
        "SESSION-002": {},
        "SESSION-003": {"minimum_sessions": 3, "time_window_seconds": 60},
        "PRIV-001": {},
        "PRIV-002": {},
        "PRIV-003": {},
    }


def complete_batch():
    return [
        session(1, "SIMSESSION-cycle0001", "session_created", 1000),
        session(2, "SIMSESSION-cycle0001", "session_terminated", 1010),
        session(3, "SIMSESSION-cycle0002", "session_created", 1012),
        session(4, "SIMSESSION-cycle0002", "session_terminated", 1022),
        session(5, "SIMSESSION-cycle0003", "session_created", 1024),
        session(6, "SIMSESSION-cycle0003", "session_terminated", 1034),
        session(7, "SIMSESSION-expiry001", "session_created", 2000),
        session(8, "SIMSESSION-expiry001", "session_expired", 2005),
        session(9, "SIMSESSION-expiry001", "session_activity", 2006),
        event(10, "role_change_attempted", 3000, request_ref="SIMREF-request001",
              actor_username="fictional_user_02", target_username="fictional_user_01",
              role_before="student", role_requested="administrator",
              authorization_decision="denied"),
        event(11, "role_changed", 3100, change_ref="SIMREF-change001",
              actor_username="fictional_user_02", target_username="fictional_user_01",
              role_before="student", role_after="staff"),
        event(12, "resource_accessed", 3101, change_ref="SIMREF-change001",
              resource_class="results", authorization_decision="allowed"),
        event(13, "privileged_action", 3200, action_code="role_assignment",
              actor_role="student", baseline_version=1),
    ]


def detect_all(events):
    alerts = []
    alerts.extend(detect_concurrent_sessions(events, maximum_active_sessions=2))
    alerts.extend(detect_expired_session_activity(events))
    alerts.extend(detect_session_churn(events, minimum_sessions=3, time_window_seconds=60))
    alerts.extend(detect_denied_privilege_change_attempts(events))
    alerts.extend(detect_role_change_then_restricted_access(events))
    alerts.extend(detect_privileged_action_anomalies(events, baseline()))
    return alerts


class AdditionalV2ContractTests(unittest.TestCase):
    def test_registry_and_exact_configuration_shapes(self):
        self.assertEqual(CONTRACT_VERSION, "additional-rules-v2")
        self.assertEqual(set(RULES), {
            "SESSION-001", "SESSION-002", "SESSION-003",
            "PRIV-001", "PRIV-002", "PRIV-003",
        })
        for rule_id, config in configuration().items():
            self.assertEqual(validate_v2_configuration(rule_id, config), config)
        with self.assertRaises(AdditionalV2ContractError):
            validate_v2_configuration("SESSION-001", {"maximum_active_sessions": True})
        with self.assertRaises(AdditionalV2ContractError):
            validate_v2_configuration("PRIV-001", {"extra": 1})

    def test_alert_contract_rejects_extra_fields_and_invalid_references(self):
        alerts = detect_all(complete_batch())
        self.assertTrue(alerts)
        for alert in alerts:
            validate_v2_alert(alert["rule_id"], alert)
        changed = dict(alerts[0], unexpected="not allowed")
        with self.assertRaises(AdditionalV2ContractError):
            validate_v2_alert(changed["rule_id"], changed)
        changed = dict(alerts[0], related_event_ids=["not-an-event-id"])
        with self.assertRaises(AdditionalV2ContractError):
            validate_v2_alert(changed["rule_id"], changed)


class AdditionalV2EvidenceVerifierTests(unittest.TestCase):
    def test_independent_replay_accepts_all_six_detector_outputs(self):
        events = complete_batch()
        alerts = detect_all(events)
        result = verify_additional_v2_alerts(events, configuration(), baseline(), alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))
        self.assertEqual(result["contract_version"], "additional-evidence-v2")

    def test_v2_alert_contract_rejects_inconsistent_threshold_metadata(self):
        alerts = detect_all(complete_batch())
        for alert in alerts:
            if alert["rule_id"] == "SESSION-001":
                changed = dict(alert, active_session_count=alert["maximum_active_sessions"])
                with self.assertRaises(AdditionalV2ContractError):
                    validate_v2_alert("SESSION-001", changed)
            if alert["rule_id"] == "SESSION-003":
                changed = dict(alert, churned_session_count=alert["minimum_sessions"] - 1)
                with self.assertRaises(AdditionalV2ContractError):
                    validate_v2_alert("SESSION-003", changed)
            if alert["rule_id"] == "PRIV-003":
                changed = dict(alert, baseline_version=2)
                with self.assertRaises(AdditionalV2ContractError):
                    validate_v2_alert("PRIV-003", changed)

    def test_alert_contract_rejects_unhashable_metadata(self):
        alerts = detect_all(complete_batch())
        for alert in alerts:
            if alert["rule_id"] == "PRIV-003":
                changed = dict(alert, action_code=["role_assignment"])
                with self.assertRaises(AdditionalV2ContractError):
                    validate_v2_alert("PRIV-003", changed)
            if alert["rule_id"] == "SESSION-001":
                changed = dict(alert, username=["fictional_user_01"])
                with self.assertRaises(AdditionalV2ContractError):
                    validate_v2_alert("SESSION-001", changed)

    def test_replay_rejects_tampered_finding(self):
        events = complete_batch()
        alerts = detect_all(events)
        changed = [dict(alert) for alert in alerts]
        changed[0]["related_event_ids"] = changed[0]["related_event_ids"][:-1]
        with self.assertRaises(AdditionalV2EvidenceError):
            verify_additional_v2_alerts(events, configuration(), baseline(), changed)

    def test_replay_rejects_missing_configuration_and_baseline(self):
        events = complete_batch()
        alerts = detect_all(events)
        with self.assertRaises(AdditionalV2EvidenceError):
            verify_additional_v2_alerts(events, {}, baseline(), alerts)
        with self.assertRaises(AdditionalV2EvidenceError):
            verify_additional_v2_alerts(events, configuration(), {}, alerts)

    def test_empty_alert_set_verifies_only_for_a_quiet_batch(self):
        events = [session(50, "SIMSESSION-quiet001", "session_created", 0)]
        result = verify_additional_v2_alerts(
            events, configuration(), baseline(), [],
        )
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 0)


if __name__ == "__main__":
    unittest.main()
