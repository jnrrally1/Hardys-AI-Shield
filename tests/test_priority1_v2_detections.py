"""Synthetic contract-v2 tests for the six Priority 1 session/privilege rules."""
import unittest
from datetime import datetime, timedelta

from app.event_contract_v2 import normalize_v2_events
from app.priority1_v2_detections import (
    detect_all_priority1_v2_rules,
    detect_concurrent_session_anomaly,
    detect_expired_session_activity,
    detect_session_churn,
    detect_unauthorized_role_change_attempts,
    detect_role_change_then_restricted_access,
    detect_privileged_action_outside_baseline,
)

BASE = datetime(2026, 12, 8, 10, 0, 0)


def common(number, kind, seconds=0, username="fictional_user_01", **fields):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 2,
        "event_type": kind,
        "username": username,
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        **fields,
    }


def session(number, kind, ref, seconds, username="fictional_user_01"):
    return common(number, kind, seconds, username, session_ref=f"SIMSESSION-{ref:08d}")


class Priority1V2DetectionTests(unittest.TestCase):
    def test_session001_detects_peak_above_limit_and_not_at_limit(self):
        events = [session(i, "session_created", i, i) for i in range(1, 5)]
        alert = detect_concurrent_session_anomaly(events)
        self.assertEqual(len(alert), 1)
        self.assertEqual(alert[0]["rule_id"], "SESSION-001")
        self.assertEqual(alert[0]["peak_active_sessions"], 4)
        self.assertEqual(detect_concurrent_session_anomaly(events[:3]), [])

    def test_session002_requires_activity_strictly_after_expiry(self):
        events = [
            session(10, "session_created", 10, 0),
            session(11, "session_expired", 10, 10),
            session(12, "session_activity", 10, 11),
        ]
        alert = detect_expired_session_activity(events)
        self.assertEqual(len(alert), 1)
        self.assertEqual(alert[0]["rule_id"], "SESSION-002")
        self.assertEqual(alert[0]["related_event_ids"], [events[0]["event_id"], events[1]["event_id"], events[2]["event_id"]])
        self.assertEqual(detect_expired_session_activity(events[:2]), [])

    def test_session003_counts_creations_in_inclusive_window(self):
        events = [session(20 + i, "session_created", 20 + i, seconds)
                  for i, seconds in enumerate((0, 75, 150, 225, 300))]
        alert = detect_session_churn(events)
        self.assertEqual(len(alert), 1)
        self.assertEqual(alert[0]["rule_id"], "SESSION-003")
        self.assertEqual(alert[0]["count"], 5)
        self.assertEqual(detect_session_churn(events[:4]), [])

    def test_priv001_only_explicit_denials_trigger(self):
        denied = common(40, "role_change_attempted",
                        request_ref="SIMREF-request0001", target_username="fictional_user_01", actor_username="fictional_user_02",
                        role_before="student", role_requested="administrator",
                        authorization_decision="denied")
        allowed = common(41, "role_change_attempted", 1,
                         request_ref="SIMREF-request0002", target_username="fictional_user_01", actor_username="fictional_user_02",
                         role_before="student", role_requested="administrator",
                         authorization_decision="allowed")
        alerts = detect_unauthorized_role_change_attempts([denied, allowed])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "PRIV-001")

    def test_priv002_requires_linked_allowed_restricted_access_in_window(self):
        change = common(50, "role_changed", actor_username="fictional_user_02",
                        target_username="fictional_user_01", role_before="student",
                        role_after="staff", change_ref="SIMREF-change0001")
        access = common(51, "resource_accessed", 60, change_ref="SIMREF-change0001",
                        resource_class="finance", authorization_decision="allowed")
        alerts = detect_role_change_then_restricted_access([change, access])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "PRIV-002")
        denied = dict(access, event_id=f"SIM-{52:032x}-0001", authorization_decision="denied")
        self.assertEqual(detect_role_change_then_restricted_access([change, denied]), [])

    def test_priv003_uses_versioned_role_action_baseline(self):
        outside = common(60, "privileged_action", actor_role="student",
                         action_code="role_assignment", baseline_version=1)
        within = common(61, "privileged_action", 1, actor_role="administrator",
                        action_code="role_assignment", baseline_version=1)
        alerts = detect_privileged_action_outside_baseline([outside, within])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "PRIV-003")

    def test_contract_rejects_live_or_malformed_events_and_duplicate_ids(self):
        valid = session(70, "session_created", 70, 0)
        invalid = dict(valid, simulated=False)
        with self.assertRaises(ValueError):
            normalize_v2_events([invalid])
        with self.assertRaises(ValueError):
            normalize_v2_events([valid, valid])

    def test_all_six_rules_are_registered_and_deterministic(self):
        events = [
            session(80, "session_created", 80, 0),
            session(81, "session_expired", 80, 1),
            session(82, "session_activity", 80, 2),
            common(83, "role_change_attempted",
                   request_ref="SIMREF-request0003", target_username="fictional_user_01", actor_username="fictional_user_02",
                   role_before="student", role_requested="administrator",
                   authorization_decision="denied"),
            common(84, "privileged_action", actor_role="student",
                   action_code="role_assignment", baseline_version=1),
        ]
        first = detect_all_priority1_v2_rules(events)
        self.assertEqual(first, detect_all_priority1_v2_rules(list(reversed(events))))
        self.assertEqual({a["rule_id"] for a in first}, {"SESSION-002", "PRIV-001", "PRIV-003"})


if __name__ == "__main__":
    unittest.main()
