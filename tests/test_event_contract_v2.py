"""Synthetic validation tests for the additive event-contract v2 parser."""
import unittest
from datetime import datetime, timedelta, timezone

from app.event_contract_v2 import normalize_v2_event, normalize_v2_events


BASE = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)


def event(n, event_type, **fields):
    common = {
        "event_id": f"SIM-{n:032x}-0001",
        "event_version": 2,
        "event_type": event_type,
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": BASE.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }
    return {**common, **fields}


class EventContractV2Tests(unittest.TestCase):
    def test_accepts_all_eight_exact_event_shapes(self):
        samples = [
            event(1, "session_created", session_ref="SIMSESSION-abcdefgh"),
            event(2, "session_terminated", session_ref="SIMSESSION-abcdefgh"),
            event(3, "session_expired", session_ref="SIMSESSION-abcdefgh"),
            event(4, "session_activity", session_ref="SIMSESSION-abcdefgh"),
            event(5, "role_change_attempted", request_ref="SIMREF-abcdefgh",
                  actor_username="fictional_user_02", target_username="fictional_user_01",
                  role_before="student", role_requested="staff", authorization_decision="denied"),
            event(6, "role_changed", change_ref="SIMREF-bcdefghi",
                  actor_username="fictional_user_02", target_username="fictional_user_01",
                  role_before="student", role_after="staff"),
            event(7, "resource_accessed", change_ref="SIMREF-bcdefghi",
                  resource_class="results", authorization_decision="allowed"),
            event(8, "privileged_action", action_code="role_assignment",
                  actor_role="administrator", baseline_version=1),
        ]
        for sample in samples:
            with self.subTest(event_type=sample["event_type"]):
                self.assertEqual(normalize_v2_event(sample), sample)

    def test_rejects_missing_and_unknown_fields(self):
        valid = event(10, "session_created", session_ref="SIMSESSION-abcdefgh")
        with self.assertRaises(ValueError):
            normalize_v2_event({k: v for k, v in valid.items() if k != "session_ref"})
        with self.assertRaises(ValueError):
            normalize_v2_event({**valid, "extra": "not allowed"})

    def test_rejects_v1_and_boolean_event_version(self):
        valid = event(11, "session_created", session_ref="SIMSESSION-abcdefgh")
        for version in (1, True, "2"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                normalize_v2_event({**valid, "event_version": version})

    def test_rejects_non_synthetic_and_unallowlisted_values(self):
        valid = event(12, "privileged_action", action_code="role_assignment",
                      actor_role="administrator", baseline_version=1)
        bad = [
            {**valid, "simulated": False},
            {**valid, "action_code": "shell_command"},
            {**valid, "actor_role": "root"},
            {**valid, "baseline_version": True},
            {**valid, "action_code": ["role_assignment"]},
            {**valid, "actor_role": ["administrator"]},
            {**valid, "session_ref": "real-session-token"},
        ]
        for sample in bad:
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                normalize_v2_event(sample)

    def test_rejects_malformed_timestamp_and_identifier(self):
        valid = event(13, "session_created", session_ref="SIMSESSION-abcdefgh")
        for sample in (
            {**valid, "timestamp": "2026-05-01T12:00:00+00:00"},
            {**valid, "session_ref": "SIMSESSION-ABC"},
            {**valid, "event_id": "real-id"},
        ):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                normalize_v2_event(sample)

    def test_rejects_duplicate_ids_and_cross_account_session_reference(self):
        created = event(20, "session_created", session_ref="SIMSESSION-abcdefgh")
        duplicate = dict(created)
        with self.assertRaises(ValueError):
            normalize_v2_events([created, duplicate])
        other = event(21, "session_activity", session_ref="SIMSESSION-abcdefgh")
        other["username"] = "fictional_user_02"
        later = (BASE + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        other["timestamp"] = later
        with self.assertRaises(ValueError):
            normalize_v2_events([created, other])

    def test_session_lifecycle_requires_one_creation_and_one_terminal_event(self):
        activity = event(30, "session_activity", session_ref="SIMSESSION-abcdefgh")
        with self.assertRaises(ValueError):
            normalize_v2_events([activity])
        created = event(31, "session_created", session_ref="SIMSESSION-abcdefgh")
        later = (BASE + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expired = event(32, "session_expired", session_ref="SIMSESSION-abcdefgh")
        expired["timestamp"] = later
        terminated = event(33, "session_terminated", session_ref="SIMSESSION-abcdefgh")
        terminated["timestamp"] = (BASE + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaises(ValueError):
            normalize_v2_events([created, expired, terminated])

    def test_rejects_no_op_role_change_attempt_and_completion(self):
        attempted = event(64, "role_change_attempted", request_ref="SIMREF-noop001",
                          actor_username="fictional_user_02", target_username="fictional_user_01",
                          role_before="student", role_requested="student",
                          authorization_decision="denied")
        changed = event(65, "role_changed", change_ref="SIMREF-noop002",
                        actor_username="fictional_user_02", target_username="fictional_user_01",
                        role_before="student", role_after="student")
        for sample in (attempted, changed):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                normalize_v2_event(sample)

    def test_rejects_duplicate_request_and_completed_change_references(self):
        first = event(60, "role_change_attempted", request_ref="SIMREF-request60",
                      actor_username="fictional_user_02", target_username="fictional_user_01",
                      role_before="student", role_requested="staff", authorization_decision="denied")
        duplicate = event(61, "role_change_attempted", request_ref="SIMREF-request60",
                          actor_username="fictional_user_02", target_username="fictional_user_01",
                          role_before="student", role_requested="staff", authorization_decision="denied")
        with self.assertRaises(ValueError):
            normalize_v2_events([first, duplicate])
        changed1 = event(62, "role_changed", change_ref="SIMREF-change62",
                         actor_username="fictional_user_02", target_username="fictional_user_01",
                         role_before="student", role_after="staff")
        changed2 = event(63, "role_changed", change_ref="SIMREF-change62",
                         actor_username="fictional_user_02", target_username="fictional_user_01",
                         role_before="student", role_after="staff")
        with self.assertRaises(ValueError):
            normalize_v2_events([changed1, changed2])

    def test_session_events_must_follow_creation_strictly(self):
        created = event(40, "session_created", session_ref="SIMSESSION-abcdefgh")
        activity = event(41, "session_activity", session_ref="SIMSESSION-abcdefgh")
        with self.assertRaises(ValueError):
            normalize_v2_events([created, activity])

    def test_input_order_does_not_change_validated_batch(self):
        created = event(50, "session_created", session_ref="SIMSESSION-abcdefgh")
        activity = event(51, "session_activity", session_ref="SIMSESSION-abcdefgh")
        activity["timestamp"] = (BASE + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        forward = normalize_v2_events([created, activity])
        reverse = normalize_v2_events([activity, created])
        self.assertEqual(
            {record["event_id"] for record in forward},
            {record["event_id"] for record in reverse},
        )


if __name__ == "__main__":
    unittest.main()
