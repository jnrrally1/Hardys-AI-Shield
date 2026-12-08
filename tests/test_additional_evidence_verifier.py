"""Independent replay tests for Priority 1 additional-rule evidence."""
import unittest
from datetime import datetime, timedelta, timezone

from app.additional_detections import (
    detect_failed_login_then_success, detect_multi_account_success_fanout,
    detect_single_account_source_fanout, detect_recovery_then_login,
    detect_multi_account_lockout_wave, detect_cross_source_recovery_fanout,
)
from app.additional_evidence_verifier import (
    AdditionalEvidenceError, verify_additional_alerts,
)
from app.additional_rule_contract import RULES


BASE = datetime(2026, 4, 1, 9, 0, 0, tzinfo=timezone.utc)


def event(n, username, event_type, source, seconds):
    return {
        "event_id": f"SIM-{n:032x}-0001", "username": username,
        "event_type": event_type, "simulated_source_id": source,
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


def config():
    return {
        rule_id: {field: bounds[0] for field, bounds in spec["config"].items()}
        for rule_id, spec in RULES.items()
    }


class AdditionalEvidenceVerifierTests(unittest.TestCase):
    def test_independent_replay_accepts_all_six_detector_outputs(self):
        events = [
            event(1, "fictional_user_01", "login_failed", "sim_src_01", 1),
            event(2, "fictional_user_01", "login_failed", "sim_src_01", 101),
            event(3, "fictional_user_01", "login_failed", "sim_src_01", 201),
            event(4, "fictional_user_01", "login_success", "sim_src_01", 301),
            event(5, "fictional_user_02", "login_success", "sim_src_01", 310),
            event(6, "fictional_user_03", "login_success", "sim_src_01", 320),
            event(7, "fictional_user_01", "login_success", "sim_src_02", 330),
            event(8, "fictional_user_01", "login_success", "sim_src_03", 340),
            event(9, "fictional_user_01", "password_reset_requested", "sim_src_02", 400),
            event(10, "fictional_user_01", "login_success", "sim_src_03", 410),
            event(11, "fictional_user_01", "password_reset_requested", "sim_src_01", 420),
            event(12, "fictional_user_01", "password_reset_requested", "sim_src_03", 430),
            event(13, "fictional_user_01", "account_locked", "sim_src_01", 440),
            event(14, "fictional_user_02", "account_locked", "sim_src_02", 450),
            event(15, "fictional_user_03", "account_locked", "sim_src_03", 460),
        ]
        alerts = []
        alerts.extend(detect_failed_login_then_success(events))
        alerts.extend(detect_multi_account_success_fanout(events))
        alerts.extend(detect_single_account_source_fanout(events))
        alerts.extend(detect_recovery_then_login(events))
        alerts.extend(detect_multi_account_lockout_wave(events))
        alerts.extend(detect_cross_source_recovery_fanout(events))
        result = verify_additional_alerts(events, config(), alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], len(alerts))

    def test_replay_rejects_tampered_count_and_contributor(self):
        events = [
            event(20, "fictional_user_01", "login_failed", "sim_src_01", 0),
            event(21, "fictional_user_01", "login_failed", "sim_src_01", 10),
            event(22, "fictional_user_01", "login_failed", "sim_src_01", 20),
            event(23, "fictional_user_01", "login_success", "sim_src_01", 30),
        ]
        alert = detect_failed_login_then_success(events)[0]
        for changed in ({**alert, "count": 99},
                        {**alert, "related_event_ids": alert["related_event_ids"][:-1]}):
            with self.subTest(changed=changed), self.assertRaises(AdditionalEvidenceError):
                verify_additional_alerts(events, config(), [changed])

    def test_replay_rejects_missing_configuration_and_malformed_batch(self):
        with self.assertRaises(AdditionalEvidenceError):
            verify_additional_alerts([], {}, [])
        with self.assertRaises(AdditionalEvidenceError):
            verify_additional_alerts([{"simulated": False}], config(), [])

    def test_empty_alert_set_is_verified_only_when_replay_is_quiet(self):
        events = [event(30, "fictional_user_01", "login_success", "sim_src_01", 0)]
        result = verify_additional_alerts(events, config(), [])
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 0)


if __name__ == "__main__":
    unittest.main()
