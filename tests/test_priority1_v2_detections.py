"""Synthetic tests for SESSION-001..003 and PRIV-001..003 (contract v2)."""
import unittest
from datetime import datetime, timedelta, timezone

from app.event_contract_v2 import normalize_v2_event, normalize_v2_events
from app.priority1_v2_detections import (
    detect_concurrent_sessions, detect_expired_session_activity, detect_session_churn,
    detect_denied_privilege_change_attempts, detect_privilege_change_then_restricted_access,
    detect_privileged_activity_outside_baseline, detect_priority1_v2_rules,
)

BASE = datetime(2026, 4, 1, 9, 0, 0, tzinfo=timezone.utc)


def event(n, username, kind, seconds, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001", "event_version": 2,
        "username": username, "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, **fields,
    }


class PriorityOneV2Tests(unittest.TestCase):
    def test_contract_is_strict_and_rejects_v1_or_extra_fields(self):
        valid = event(1, "fictional_user_01", "session_created", 0,
                      session_ref="SIMSESSION-session0001")
        self.assertEqual(normalize_v2_event(valid), valid)
        with self.assertRaises(ValueError):
            normalize_v2_event(dict(valid, event_version=1))
        with self.assertRaises(ValueError):
            normalize_v2_event(dict(valid, cookie="not-allowed"))

    def test_contract_requires_unique_event_ids_and_valid_session_lifecycle(self):
        created = event(2, "fictional_user_01", "session_created", 0,
                        session_ref="SIMSESSION-session0002")
        with self.assertRaises(ValueError):
            normalize_v2_events([created, created])
        activity = event(3, "fictional_user_01", "session_activity", 1,
                         session_ref="SIMSESSION-session0003")
        with self.assertRaises(ValueError):
            normalize_v2_events([activity])

    def test_session001_detects_simultaneous_active_sessions_and_closes_them(self):
        events = [
            event(10, "fictional_user_01", "session_created", 0, session_ref="SIMSESSION-session0010"),
            event(11, "fictional_user_01", "session_created", 1, session_ref="SIMSESSION-session0011"),
            event(12, "fictional_user_01", "session_created", 2, session_ref="SIMSESSION-session0012"),
            event(13, "fictional_user_01", "session_created", 3, session_ref="SIMSESSION-session0013"),
        ]
        alerts = detect_concurrent_sessions(events, maximum_active_sessions=3)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SESSION-001")
        self.assertEqual(alerts[0]["count"], 4)
        closed_before_next_create = events[:3] + [
            event(14, "fictional_user_01", "session_terminated", 3,
                  session_ref="SIMSESSION-session0010"),
            event(15, "fictional_user_01", "session_created", 4,
                  session_ref="SIMSESSION-session0014"),
        ]
        self.assertEqual(
            detect_concurrent_sessions(closed_before_next_create, maximum_active_sessions=3), []
        )

    def test_session002_requires_activity_strictly_after_expiry(self):
        session = "SIMSESSION-session0020"
        events = [
            event(20, "fictional_user_01", "session_created", 0, session_ref=session),
            event(21, "fictional_user_01", "session_expired", 10, session_ref=session),
            event(22, "fictional_user_01", "session_activity", 10, session_ref=session),
        ]
        self.assertEqual(detect_expired_session_activity(events), [])
        events[2]["timestamp"] = (BASE + timedelta(seconds=11)).strftime("%Y-%m-%dT%H:%M:%SZ")
        alerts = detect_expired_session_activity(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SESSION-002")

    def test_session003_counts_create_and_terminate_lifecycle_events(self):
        events = []
        for i, (created_at, ended_at) in enumerate(((0, 30), (60, 90), (120, 150)), 30):
            ref = f"SIMSESSION-session{i:04d}"
            events.append(event(i * 2, "fictional_user_01", "session_created", created_at, session_ref=ref))
            events.append(event(i * 2 + 1, "fictional_user_01", "session_terminated", ended_at, session_ref=ref))
        alerts = detect_session_churn(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "SESSION-003")
        self.assertEqual(alerts[0]["count"], 6)

    def test_priv001_only_reports_denied_role_change_attempts(self):
        events = [
            event(50, "fictional_user_02", "role_change_attempted", 0,
                  request_ref="SIMREF-request0050", actor_username="fictional_user_01",
                  target_username="fictional_user_02", role_before="student",
                  role_requested="administrator", authorization_decision="denied"),
            event(51, "fictional_user_02", "role_change_attempted", 1,
                  request_ref="SIMREF-request0051", actor_username="fictional_user_01",
                  target_username="fictional_user_02", role_before="student",
                  role_requested="staff", authorization_decision="allowed"),
        ]
        alerts = detect_denied_privilege_change_attempts(events)
        self.assertEqual([a["rule_id"] for a in alerts], ["PRIV-001"])
        self.assertIn("no successful privilege change", alerts[0]["message"])

    def test_priv002_requires_linked_change_then_allowed_restricted_access(self):
        ref = "SIMREF-change0060"
        change = event(60, "fictional_user_02", "role_changed", 0,
                       change_ref=ref, actor_username="fictional_user_01",
                       target_username="fictional_user_02", role_before="student",
                       role_after="staff")
        access = event(61, "fictional_user_02", "resource_accessed", 600,
                       change_ref=ref, resource_class="finance", authorization_decision="allowed")
        self.assertEqual(len(detect_privilege_change_then_restricted_access([change, access])), 1)
        access["authorization_decision"] = "denied"
        self.assertEqual(detect_privilege_change_then_restricted_access([change, access]), [])

    def test_priv003_requires_explicit_matching_baseline(self):
        baseline = {"baseline_version": 1, "permitted": [
            {"role": "administrator", "action_code": "role_assignment"},
        ]}
        events = [
            event(70, "fictional_user_01", "privileged_action", 0,
                  action_code="role_assignment", actor_role="administrator", baseline_version=1),
            event(71, "fictional_user_02", "privileged_action", 1,
                  action_code="configuration_read", actor_role="staff", baseline_version=1),
        ]
        alerts = detect_privileged_activity_outside_baseline(events, baseline)
        self.assertEqual([a["rule_id"] for a in alerts], ["PRIV-003"])
        with self.assertRaises(ValueError):
            detect_privileged_activity_outside_baseline(events, None)
        with self.assertRaises(ValueError):
            detect_privileged_activity_outside_baseline(
                [dict(events[0], baseline_version=2)], baseline)

    def test_all_six_detectors_reject_malformed_batches(self):
        valid = event(80, "fictional_user_01", "session_created", 0,
                      session_ref="SIMSESSION-session0080")
        invalid = dict(valid, simulated=False)
        detectors = (
            detect_concurrent_sessions, detect_expired_session_activity, detect_session_churn,
            detect_denied_privilege_change_attempts, detect_privilege_change_then_restricted_access,
        )
        for detector in detectors:
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])
        with self.assertRaises(ValueError):
            detect_privileged_activity_outside_baseline([valid, invalid], {
                "baseline_version": 1,
                "permitted": [{"role": "administrator", "action_code": "role_assignment"}],
            })

    def test_dispatch_is_deterministic(self):
        events = [
            event(90, "fictional_user_02", "role_change_attempted", 0,
                  request_ref="SIMREF-request0090", actor_username="fictional_user_01",
                  target_username="fictional_user_02", role_before="student",
                  role_requested="administrator", authorization_decision="denied"),
            event(91, "fictional_user_02", "privileged_action", 1,
                  action_code="configuration_read", actor_role="staff", baseline_version=1),
        ]
        baseline = {"baseline_version": 1, "permitted": [{"role": "administrator",
            "action_code": "role_assignment"}]}
        forward = detect_priority1_v2_rules(events, baseline)
        reverse = detect_priority1_v2_rules(list(reversed(events)), baseline)
        self.assertEqual(forward, reverse)
        self.assertEqual({a["rule_id"] for a in forward}, {"PRIV-001", "PRIV-003"})


if __name__ == "__main__":
    unittest.main()
