"""Stage 7.3 cross-layer integration tests using fictional data and temporary stores."""

import tempfile
import unittest
import uuid
from pathlib import Path

from app.detection_batches import (
    create_fresh_batch_database,
    get_detection_batch,
    persist_detection_batch,
)
from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_multiple_account_failures,
    detect_repeated_failed_logins,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
    detect_unusual_logins,
)
from app.evidence_store import (
    create_fresh_evidence_database,
    get_detection_evidence_set,
    persist_detection_evidence_set,
    verify_detection_evidence_set,
)
from app.evidence_verifier import build_detection_evidence
from app.log_parser import normalize_events
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.rule_explanations import build_alert_explanation
from app.simulator import generate_sample_events
from app.storage import (
    get_alerts,
    get_events,
    initialize_database,
    store_analysis,
)

CONFIGURATION = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}


def six_rule_fixture():
    """Build a deterministic synthetic batch that exercises all six rules."""
    rows = []

    def add(username, event_type, second, source="sim_src_01"):
        index = len(rows) + 1
        rows.append({
            "event_id": f"SIM-{index:032x}-0000",
            "username": username,
            "event_type": event_type,
            "simulated_source_id": source,
            "timestamp": f"2026-01-15T{second}Z",
            "simulated": True,
        })

    add("fictional_user_01", "login_failed", "09:00:00")
    add("fictional_user_01", "login_failed", "09:00:01")
    add("fictional_user_01", "login_failed", "09:00:02")
    add("fictional_user_02", "login_failed", "09:00:01")
    add("fictional_user_03", "login_failed", "09:00:02")
    add("fictional_user_01", "login_success", "20:00:00", "sim_src_03")
    add("fictional_user_02", "mfa_failed", "10:00:00")
    add("fictional_user_02", "mfa_failed", "10:00:01")
    add("fictional_user_02", "mfa_failed", "10:00:02")
    add("fictional_user_03", "password_reset_requested", "11:00:00")
    add("fictional_user_03", "password_reset_requested", "11:00:01")
    add("fictional_user_03", "password_reset_requested", "11:00:02")
    add("fictional_user_04", "login_failed", "12:00:00")
    add("fictional_user_04", "mfa_failed", "12:00:01")
    add("fictional_user_04", "login_failed", "12:00:02")
    add("fictional_user_04", "account_locked", "12:00:03")
    return rows


def run_six_detectors(events):
    return (
        detect_repeated_failed_logins(events)
        + detect_multiple_account_failures(events)
        + detect_unusual_logins(events, FICTIONAL_LOGIN_BASELINES_V1)
        + detect_repeated_mfa_failures(events)
        + detect_repeated_password_reset_requests(events)
        + detect_account_lock_after_auth_failures(events)
    )


class Stage73EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_simulator_parser_detector_v2_storage_and_reviewer_flow(self):
        raw_events = generate_sample_events()
        events = normalize_events(raw_events)
        alerts = detect_repeated_failed_logins(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-001")

        dashboard_db = self.root / "dashboard-v2.sqlite"
        initialize_database(dashboard_db)
        stored = store_analysis(events, alerts, dashboard_db)

        persisted_events = get_events(dashboard_db)
        persisted_alerts = get_alerts(dashboard_db)
        self.assertEqual(
            {row["event_id"] for row in persisted_events},
            {row["event_id"] for row in events},
        )
        self.assertEqual(len(persisted_alerts), 1)
        explanation = build_alert_explanation(
            persisted_alerts[0],
            persisted_events,
            original_batch_events=events,
        )
        self.assertTrue(explanation["available"])
        self.assertEqual(explanation["rule_id"], "AUTH-001")
        self.assertEqual(
            [row["event_id"] for row in explanation["related_events"]],
            stored[0]["related_event_ids"],
        )

    def test_invalid_simulated_input_stops_before_any_v2_persistence(self):
        events = generate_sample_events()
        events[-1]["simulated"] = False
        with self.assertRaises(ValueError):
            normalize_events(events)

        dashboard_db = self.root / "invalid-input.sqlite"
        initialize_database(dashboard_db)
        self.assertEqual(get_events(dashboard_db), [])
        self.assertEqual(get_alerts(dashboard_db), [])

    def test_six_rule_batch_flows_through_v3_to_v4_and_replays(self):
        events = normalize_events(six_rule_fixture())
        alerts = run_six_detectors(events)
        self.assertEqual(
            {alert["rule_id"] for alert in alerts},
            {"AUTH-001", "AUTH-002", "AUTH-003", "ACCOUNT-001", "ACCOUNT-002", "ACCOUNT-003"},
        )

        batch_db = self.root / "batches-v3.sqlite"
        evidence_db = self.root / "evidence-v4.sqlite"
        create_fresh_batch_database(batch_db)
        create_fresh_evidence_database(evidence_db)
        batch_id = str(uuid.uuid4())
        persisted_batch = persist_detection_batch(batch_db, batch_id, events, alerts)
        retrieved_batch = get_detection_batch(batch_db, batch_id)
        self.assertEqual(persisted_batch["event_digest"], retrieved_batch["event_digest"])
        self.assertEqual(
            {event["event_id"] for event in retrieved_batch["events"]},
            {event["event_id"] for event in events},
        )

        evidence_records = build_detection_evidence(
            events, CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1
        )
        saved = persist_detection_evidence_set(
            evidence_db, batch_db, batch_id, evidence_records,
            CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        )
        envelope = get_detection_evidence_set(evidence_db, saved["evidence_set_id"])
        self.assertEqual(
            {event["event_id"] for event in envelope["event_snapshot"]["events"]},
            {event["event_id"] for event in events},
        )
        verification = verify_detection_evidence_set(
            evidence_db, saved["evidence_set_id"], batch_db
        )
        self.assertEqual(verification["replay_status"], "matched")
        self.assertEqual(verification["external_batch_comparison"], "matched")
        self.assertEqual(verification["authenticity"], "unavailable")
        self.assertEqual(verification["authorization"], "unavailable")
        self.assertEqual(verification["provenance"], "not_established")

    def test_zero_alert_batch_flows_through_v3_to_v4_and_replays(self):
        events = [{
            "event_id": "SIM-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-0000",
            "username": "fictional_user_01",
            "event_type": "login_success",
            "simulated_source_id": "sim_src_01",
            "timestamp": "2026-01-15T09:00:00Z",
            "simulated": True,
        }]
        events = normalize_events(events)
        self.assertEqual(run_six_detectors(events), [])

        batch_db = self.root / "quiet-batches-v3.sqlite"
        evidence_db = self.root / "quiet-evidence-v4.sqlite"
        create_fresh_batch_database(batch_db)
        create_fresh_evidence_database(evidence_db)
        batch_id = str(uuid.uuid4())
        persist_detection_batch(batch_db, batch_id, events, [])
        records = build_detection_evidence(
            events, CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1
        )
        self.assertEqual(records, [])
        saved = persist_detection_evidence_set(
            evidence_db, batch_db, batch_id, [], CONFIGURATION,
            FICTIONAL_LOGIN_BASELINES_V1,
        )
        verification = verify_detection_evidence_set(
            evidence_db, saved["evidence_set_id"], batch_db
        )
        self.assertEqual(verification["replay_status"], "matched")
        self.assertEqual(verification["record_count"], 0)
        self.assertEqual(verification["event_count"], 1)
        self.assertEqual(verification["external_batch_comparison"], "matched")


if __name__ == "__main__":
    unittest.main()
