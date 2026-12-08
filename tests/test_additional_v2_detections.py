"""Synthetic-only tests for Priority 1 session and privilege detectors."""

import unittest
from datetime import datetime, timedelta, timezone

from app.additional_v2_detections import (
    detect_concurrent_sessions, detect_expired_session_activity,
    detect_session_churn, detect_denied_privilege_change_attempts,
    detect_role_change_then_restricted_access, detect_privileged_action_anomalies,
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


class PriorityOneV2DetectorTests(unittest.TestCase):
    def test_session001_detects_only_when_active_limit_is_exceeded(self):
        events = [
            session(1, "SIMSESSION-session01", "session_created", 0),
            session(2, "SIMSESSION-session02", "session_created", 10),
        ]
        self.assertEqual(detect_concurrent_sessions(events), [])
        events.append(session(3, "SIMSESSION-session03", "session_created", 20))
        alerts = detect_concurrent_sessions(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["active_session_count"], 3)

    def test_session001_excludes_sessions_ended_at_or_before_observation(self):
        events = [
            session(10, "SIMSESSION-session10", "session_created", 0),
            session(11, "SIMSESSION-session10", "session_terminated", 5),
            session(12, "SIMSESSION-session12", "session_created", 6),
            session(13, "SIMSESSION-session13", "session_created", 7),
            session(14, "SIMSESSION-session14", "session_created", 8),
        ]
        alerts = detect_concurrent_sessions(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["active_session_count"], 3)

    def test_session002_requires_activity_strictly_after_expiry(self):
        events = [
            session(20, "SIMSESSION-session20", "session_created", 0),
            session(21, "SIMSESSION-session20", "session_expired", 5),
            session(22, "SIMSESSION-session20", "session_activity", 6),
        ]
        alerts = detect_expired_session_activity(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SESSION-002")

    def test_session002_same_timestamp_activity_is_not_ordered_after_expiry(self):
        events = [
            session(30, "SIMSESSION-session30", "session_created", 0),
            session(31, "SIMSESSION-session30", "session_expired", 5),
            session(32, "SIMSESSION-session30", "session_activity", 5),
        ]
        self.assertEqual(detect_expired_session_activity(events), [])

    def test_session003_counts_distinct_churned_sessions(self):
        events = [
            session(40, "SIMSESSION-session40", "session_created", 0),
            session(41, "SIMSESSION-session40", "session_terminated", 10),
            session(42, "SIMSESSION-session42", "session_created", 20),
            session(43, "SIMSESSION-session42", "session_terminated", 30),
        ]
        self.assertEqual(detect_session_churn(events), [])
        events += [
            session(44, "SIMSESSION-session44", "session_created", 40),
            session(45, "SIMSESSION-session44", "session_terminated", 50),
        ]
        alerts = detect_session_churn(events, minimum_sessions=3, time_window_seconds=60)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["churned_session_count"], 3)

    def test_session003_requires_creation_and_termination_inside_same_window(self):
        events = [
            session(46, "SIMSESSION-session46", "session_created", 0),
            session(47, "SIMSESSION-session46", "session_terminated", 10),
            session(48, "SIMSESSION-session48", "session_created", 700),
            session(49, "SIMSESSION-session48", "session_terminated", 710),
            session(146, "SIMSESSION-session49", "session_created", 720),
            session(147, "SIMSESSION-session49", "session_terminated", 730),
        ]
        self.assertEqual(
            detect_session_churn(events, minimum_sessions=3, time_window_seconds=60),
            [],
        )

    def test_priv001_reports_denial_without_claiming_escalation(self):
        denied = event(
            50, "role_change_attempted", request_ref="SIMREF-request50",
            actor_username="fictional_user_02", target_username="fictional_user_01",
            role_before="student", role_requested="administrator",
            authorization_decision="denied",
        )
        alerts = detect_denied_privilege_change_attempts([denied])
        self.assertEqual(len(alerts), 1)
        self.assertIn("no successful privilege change", alerts[0]["message"])

    def test_priv001_does_not_alert_on_allowed_attempt(self):
        allowed = event(
            51, "role_change_attempted", request_ref="SIMREF-request51",
            actor_username="fictional_user_02", target_username="fictional_user_01",
            role_before="student", role_requested="staff",
            authorization_decision="allowed",
        )
        self.assertEqual(detect_denied_privilege_change_attempts([allowed]), [])

    def test_priv002_requires_matching_reference_and_strict_time_order(self):
        changed = event(
            60, "role_changed", change_ref="SIMREF-change60",
            actor_username="fictional_user_02", target_username="fictional_user_01",
            role_before="student", role_after="staff",
        )
        unrelated = event(
            61, "resource_accessed", 1, change_ref="SIMREF-change61",
            resource_class="results", authorization_decision="allowed",
        )
        self.assertEqual(detect_role_change_then_restricted_access([changed, unrelated]), [])
        access = event(
            62, "resource_accessed", 2, change_ref="SIMREF-change60",
            resource_class="results", authorization_decision="allowed",
        )
        self.assertEqual(len(detect_role_change_then_restricted_access([changed, access])), 1)

    def test_priv002_requires_the_accessing_account_to_match_the_change_target(self):
        changed = event(
            65, "role_changed", change_ref="SIMREF-change65",
            actor_username="fictional_user_02", target_username="fictional_user_01",
            role_before="student", role_after="staff",
        )
        access = event(
            66, "resource_accessed", 1, change_ref="SIMREF-change65",
            resource_class="results", authorization_decision="allowed",
        )
        access["username"] = "fictional_user_02"
        self.assertEqual(detect_role_change_then_restricted_access([changed, access]), [])

    def test_priv002_ignores_nonrestricted_resource_classes(self):\n        changed = event(67, "role_changed", change_ref="SIMREF-change67",\n                        actor_username="fictional_user_02", target_username="fictional_user_01",\n                        role_before="student", role_after="staff")\n        access = event(68, "resource_accessed", 1, change_ref="SIMREF-change67",\n                       resource_class="profile", authorization_decision="allowed")\n        self.assertEqual(detect_role_change_then_restricted_access([changed, access]), [])\n\n    def test_priv002_same_timestamp_is_not_treated_as_after(self):
        changed = event(
            63, "role_changed", change_ref="SIMREF-change63",
            actor_username="fictional_user_02", target_username="fictional_user_01",
            role_before="student", role_after="staff",
        )
        access = event(
            64, "resource_accessed", 0, change_ref="SIMREF-change63",
            resource_class="results", authorization_decision="allowed",
        )
        self.assertEqual(detect_role_change_then_restricted_access([changed, access]), [])

    def test_priv003_uses_supplied_versioned_baseline(self):
        action = event(
            70, "privileged_action", action_code="role_assignment",
            actor_role="student", baseline_version=1,
        )
        alerts = detect_privileged_action_anomalies([action], baseline())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "PRIV-003")
        allowed = event(
            71, "privileged_action", action_code="configuration_read",
            actor_role="student", baseline_version=1,
        )
        self.assertEqual(detect_privileged_action_anomalies([allowed], baseline()), [])

    def test_priv003_rejects_missing_or_unbounded_baseline(self):
        action = event(
            72, "privileged_action", action_code="role_assignment",
            actor_role="student", baseline_version=1,
        )
        for bad in (
            {},
            {"baseline_version": True, "allowed_actions": baseline()["allowed_actions"]},
            {"baseline_version": 1, "allowed_actions": {**baseline()["allowed_actions"], "root": []}},
            {"baseline_version": 1, "allowed_actions": {**baseline()["allowed_actions"], "student": ["unknown"]}},
            {"baseline_version": 1, "allowed_actions": {**baseline()["allowed_actions"], "student": [["nested"]]}},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                detect_privileged_action_anomalies([action], bad)

    def test_all_detectors_reject_mixed_or_malformed_contract_data(self):
        valid = session(80, "SIMSESSION-session80", "session_created", 0)
        invalid = dict(valid, event_version=1)
        for detector, args in (
            (detect_concurrent_sessions, ()),
            (detect_expired_session_activity, ()),
            (detect_session_churn, ()),
            (detect_denied_privilege_change_attempts, ()),
            (detect_role_change_then_restricted_access, ()),
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid], *args)
        with self.assertRaises(ValueError):
            detect_privileged_action_anomalies([valid, invalid], baseline())


if __name__ == "__main__":
    unittest.main()
