"""Temporary-file tests for the isolated additional-rule evidence store."""

import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.storage import DEFAULT_DATABASE_PATH
from app.additional_rule_contract import RULES as V1_RULES
from app.additional_detections import (
    detect_failed_login_then_success, detect_multi_account_success_fanout,
    detect_single_account_source_fanout, detect_recovery_then_login,
    detect_multi_account_lockout_wave, detect_cross_source_recovery_fanout,
)
from app.additional_v2_detections import (
    detect_concurrent_sessions, detect_expired_session_activity,
    detect_session_churn, detect_denied_privilege_change_attempts,
    detect_role_change_then_restricted_access, detect_privileged_action_anomalies,
)
from app.additional_evidence_store import (
    AdditionalEvidenceStoreError, persist_verified_additional_batch,
    load_verified_additional_batch,
)
from app.additional_dashboard import get_verified_additional_alerts

BASE = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)


def v1_event(n, kind, seconds):
    return {
        "event_id": f"SIM-{n:032x}-0001",
        "username": "fictional_user_01",
        "event_type": kind,
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


def v1_configuration():
    return {
        rule_id: {field: bounds[0] for field, bounds in spec["config"].items()}
        for rule_id, spec in V1_RULES.items()
    }


def v1_alerts(events):
    alerts = []
    alerts.extend(detect_failed_login_then_success(events))
    alerts.extend(detect_multi_account_success_fanout(events))
    alerts.extend(detect_single_account_source_fanout(events))
    alerts.extend(detect_recovery_then_login(events))
    alerts.extend(detect_multi_account_lockout_wave(events))
    alerts.extend(detect_cross_source_recovery_fanout(events))
    return alerts


def v2_event(n, kind, seconds=0, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001",
        "event_version": 2,
        "event_type": kind,
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        **fields,
    }


def v2_session(n, ref, kind, seconds):
    return v2_event(n, kind, seconds, session_ref=ref)


def v2_baseline():
    return {
        "baseline_version": 1,
        "allowed_actions": {
            "student": ["configuration_read"],
            "staff": ["configuration_read", "account_unlock"],
            "support": ["configuration_read", "account_unlock"],
            "administrator": ["configuration_read", "account_unlock", "role_assignment", "permission_update"],
        },
    }


def v2_configuration():
    return {
        "SESSION-001": {"maximum_active_sessions": 2},
        "SESSION-002": {},
        "SESSION-003": {"minimum_sessions": 3, "time_window_seconds": 60},
        "PRIV-001": {},
        "PRIV-002": {},
        "PRIV-003": {},
    }


def v2_batch():
    return [
        v2_session(1, "SIMSESSION-cycle0001", "session_created", 1000),
        v2_session(2, "SIMSESSION-cycle0001", "session_terminated", 1010),
        v2_session(3, "SIMSESSION-cycle0002", "session_created", 1012),
        v2_session(4, "SIMSESSION-cycle0002", "session_terminated", 1022),
        v2_session(5, "SIMSESSION-cycle0003", "session_created", 1024),
        v2_session(6, "SIMSESSION-cycle0003", "session_terminated", 1034),
        v2_session(7, "SIMSESSION-expiry001", "session_created", 2000),
        v2_session(8, "SIMSESSION-expiry001", "session_expired", 2005),
        v2_session(9, "SIMSESSION-expiry001", "session_activity", 2006),
        v2_event(10, "role_change_attempted", 3000, request_ref="SIMREF-request001",
                 actor_username="fictional_user_02", target_username="fictional_user_01",
                 role_before="student", role_requested="administrator",
                 authorization_decision="denied"),
        v2_event(11, "role_changed", 3100, change_ref="SIMREF-change001",
                 actor_username="fictional_user_02", target_username="fictional_user_01",
                 role_before="student", role_after="staff"),
        v2_event(12, "resource_accessed", 3101, change_ref="SIMREF-change001",
                 resource_class="results", authorization_decision="allowed"),
        v2_event(13, "privileged_action", 3200, action_code="role_assignment",
                 actor_role="student", baseline_version=1),
    ]


def v2_alerts(events, baseline):
    alerts = []
    alerts.extend(detect_concurrent_sessions(events, maximum_active_sessions=2))
    alerts.extend(detect_expired_session_activity(events))
    alerts.extend(detect_session_churn(events, minimum_sessions=3, time_window_seconds=60))
    alerts.extend(detect_denied_privilege_change_attempts(events))
    alerts.extend(detect_role_change_then_restricted_access(events))
    alerts.extend(detect_privileged_action_anomalies(events, baseline))
    return alerts


class AdditionalEvidenceStoreTests(unittest.TestCase):
    def test_v1_batch_is_verified_persisted_and_read_through_read_only_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "additional-v1.db"
            events = [
                v1_event(1, "login_failed", 1),
                v1_event(2, "login_failed", 2),
                v1_event(3, "login_failed", 3),
                v1_event(4, "login_success", 4),
            ]
            alerts = v1_alerts(events)
            saved = persist_verified_additional_batch(
                path, "additional-evidence-v1", events, v1_configuration(), alerts,
            )
            self.assertTrue(path.is_file())
            loaded = load_verified_additional_batch(path, saved["batch_id"])
            self.assertTrue(loaded["verified"])
            self.assertEqual(loaded["verified_alert_count"], len(alerts))
            dashboard = get_verified_additional_alerts(path, saved["batch_id"])
            self.assertTrue(dashboard["verified"])
            self.assertEqual(dashboard["alert_count"], len(alerts))

    def test_v2_batch_is_verified_persisted_and_replayed_at_read_time(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "additional-v2.db"
            events = v2_batch()
            baseline = v2_baseline()
            alerts = v2_alerts(events, baseline)
            saved = persist_verified_additional_batch(
                path, "additional-evidence-v2", events, v2_configuration(), alerts,
                baseline=baseline,
            )
            loaded = load_verified_additional_batch(path, saved["batch_id"])
            self.assertTrue(loaded["verified"])
            self.assertEqual(loaded["verified_alert_count"], len(alerts))

    def test_invalid_evidence_is_rejected_before_database_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "must-not-exist.db"
            events = [v1_event(1, "login_success", 0)]
            with self.assertRaises(ValueError):
                persist_verified_additional_batch(
                    path, "additional-evidence-v1", events, v1_configuration(),
                    [{"rule_id": "AUTH-004"}],
                )
            self.assertFalse(path.exists())

    def test_existing_file_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.db"
            path.write_text("preserve this file", encoding="utf-8")
            with self.assertRaises(AdditionalEvidenceStoreError):
                persist_verified_additional_batch(
                    path, "additional-evidence-v1", [], v1_configuration(), [],
                )
            self.assertEqual(path.read_text(encoding="utf-8"), "preserve this file")

    def test_legacy_default_database_path_is_rejected(self):
        with self.assertRaises(AdditionalEvidenceStoreError):
            persist_verified_additional_batch(
                DEFAULT_DATABASE_PATH, "additional-evidence-v1", [],
                v1_configuration(), [],
            )

    def test_missing_explicit_path_and_missing_database_are_rejected(self):
        with self.assertRaises(AdditionalEvidenceStoreError):
            persist_verified_additional_batch(
                None, "additional-evidence-v1", [], v1_configuration(), [],
            )
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(AdditionalEvidenceStoreError):
                load_verified_additional_batch(Path(directory) / "missing.db", "0" * 32)

    def test_read_time_replay_rejects_tampered_alert_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tamper.db"
            events = [
                v1_event(1, "login_failed", 1),
                v1_event(2, "login_failed", 2),
                v1_event(3, "login_failed", 3),
                v1_event(4, "login_success", 4),
            ]
            saved = persist_verified_additional_batch(
                path, "additional-evidence-v1", events, v1_configuration(), v1_alerts(events),
            )
            connection = sqlite3.connect(path)
            try:
                with connection:
                    connection.execute(
                        "UPDATE evidence_batches SET alerts_json = ? WHERE batch_id = ?",
                        (json.dumps([]), saved["batch_id"]),
                    )
            finally:
                connection.close()
            with self.assertRaises(AdditionalEvidenceStoreError):
                load_verified_additional_batch(path, saved["batch_id"])


if __name__ == "__main__":
    unittest.main()
