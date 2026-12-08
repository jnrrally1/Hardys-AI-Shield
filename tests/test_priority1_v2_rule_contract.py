"""Tests for strict Priority 1 v2 alert metadata."""
import unittest
from datetime import datetime, timedelta, timezone

from app.priority1_v2_rule_contract import validate_priority1_v2_alert
from app.priority1_v2_detections import (
    detect_concurrent_sessions, detect_expired_session_activity, detect_session_churn,
    detect_denied_privilege_change_attempts, detect_privilege_change_then_restricted_access,
    detect_privileged_activity_outside_baseline,
)

BASE = datetime(2026, 4, 1, 9, 0, tzinfo=timezone.utc)


def event(n, username, kind, seconds, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001", "event_version": 2,
        "username": username, "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, **fields,
    }


class PriorityOneV2AlertContractTests(unittest.TestCase):
    def test_accepts_alerts_from_all_six_rules_and_rejects_tampering(self):
        session_events = [
            event(i, "fictional_user_01", "session_created", i,
                  session_ref=f"SIMSESSION-session{i:04d}") for i in range(1, 5)
        ]
        expired_ref = "SIMSESSION-expired001"
        expiry_events = [
            event(10, "fictional_user_01", "session_created", 0, session_ref=expired_ref),
            event(11, "fictional_user_01", "session_expired", 10, session_ref=expired_ref),
            event(12, "fictional_user_01", "session_activity", 11, session_ref=expired_ref),
        ]
        churn_events = []
        for i, (start, end) in enumerate(((0, 30), (60, 90), (120, 150)), 20):
            ref = f"SIMSESSION-churn{i:04d}"
            churn_events.extend([
                event(i * 2, "fictional_user_01", "session_created", start, session_ref=ref),
                event(i * 2 + 1, "fictional_user_01", "session_terminated", end, session_ref=ref),
            ])
        priv1 = [event(40, "fictional_user_02", "role_change_attempted", 0,
            request_ref="SIMREF-request0040", actor_username="fictional_user_01",
            target_username="fictional_user_02", role_before="student",
            role_requested="administrator", authorization_decision="denied")]
        change_ref = "SIMREF-change0041"
        priv2 = [
            event(41, "fictional_user_02", "role_changed", 0, change_ref=change_ref,
                actor_username="fictional_user_01", target_username="fictional_user_02",
                role_before="student", role_after="staff"),
            event(42, "fictional_user_02", "resource_accessed", 5, change_ref=change_ref,
                resource_class="finance", authorization_decision="allowed"),
        ]
        priv3 = [event(43, "fictional_user_01", "privileged_action", 0,
            action_code="configuration_read", actor_role="staff", baseline_version=1)]
        baseline = {"baseline_version": 1, "permitted": [
            {"role": "administrator", "action_code": "role_assignment"}]}
        alerts = (
            detect_concurrent_sessions(session_events)
            + detect_expired_session_activity(expiry_events)
            + detect_session_churn(churn_events)
            + detect_denied_privilege_change_attempts(priv1)
            + detect_privilege_change_then_restricted_access(priv2)
            + detect_privileged_activity_outside_baseline(priv3, baseline)
        )
        self.assertEqual({a["rule_id"] for a in alerts}, {
            "SESSION-001", "SESSION-002", "SESSION-003",
            "PRIV-001", "PRIV-002", "PRIV-003",
        })
        for alert in alerts:
            self.assertEqual(validate_priority1_v2_alert(alert), alert)
            tampered = dict(alert, count=alert["count"] + 1)
            with self.subTest(rule_id=alert["rule_id"]), self.assertRaises(ValueError):
                validate_priority1_v2_alert(tampered)

    def test_rejects_unknown_rule_extra_fields_and_malformed_event_refs(self):
        alert = {
            "rule_id": "SESSION-001", "username": "fictional_user_01", "count": 4,
            "maximum_active_sessions": 3,
            "related_event_ids": [f"SIM-{i:032x}-0001" for i in range(1, 5)],
            "detection_timestamp": "2026-04-01T09:00:00Z",
            "severity": "medium", "message": "synthetic alert",
        }
        self.assertEqual(validate_priority1_v2_alert(alert), alert)
        with self.assertRaises(ValueError):
            validate_priority1_v2_alert(dict(alert, unexpected="field"))
        with self.assertRaises(ValueError):
            validate_priority1_v2_alert(dict(alert, rule_id="FAKE-001"))
        with self.assertRaises(ValueError):
            validate_priority1_v2_alert(dict(alert, related_event_ids=["not-an-event"]))


if __name__ == "__main__":
    unittest.main()
