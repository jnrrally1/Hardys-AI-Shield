"""Schema-v4 evidence persistence tests; all fixtures are fictional."""
import copy
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from app.detection_batches import create_fresh_batch_database, persist_detection_batch
from app.evidence_store import (
    EvidenceStorePathOccupied,
    _validate_envelope,
    create_fresh_evidence_database,
    get_detection_evidence_set,
    list_detection_evidence_sets,
    persist_detection_evidence_set,
    verify_detection_evidence_set,
)
from app.evidence_verifier import build_detection_evidence
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1

CONFIG = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}


def make_events():
    rows = []
    def add(username, kind, second, source="sim_src_01"):
        number = len(rows) + 1
        rows.append({
            "event_id": f"SIM-{number:032x}-0000",
            "username": username,
            "event_type": kind,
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


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.batch_path = root / "batches.sqlite"
        self.evidence_path = root / "evidence.sqlite"
        self.events = make_events()
        create_fresh_batch_database(self.batch_path)
        create_fresh_evidence_database(self.evidence_path)
        self.batch_id = str(uuid.uuid4())
        persist_detection_batch(self.batch_path, self.batch_id, self.events, [])
        self.records = build_detection_evidence(
            self.events, CONFIG, FICTIONAL_LOGIN_BASELINES_V1
        )
        result = persist_detection_evidence_set(
            self.evidence_path, self.batch_path, self.batch_id, self.records,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        self.evidence_set_id = result["evidence_set_id"]

    def tearDown(self):
        self.temp.cleanup()

    def test_persists_and_replays_complete_evidence_set(self):
        result = verify_detection_evidence_set(
            self.evidence_path, self.evidence_set_id, self.batch_path
        )
        self.assertEqual(result["status"], "verified_replay_internal_digests_only")
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["external_batch_comparison"], "matched")
        self.assertEqual(result["authenticity"], "unavailable")
        self.assertEqual(result["authorization"], "unavailable")
        self.assertEqual(result["provenance"], "not_established")

    def test_persists_and_replays_complete_zero_alert_evidence_set(self):
        quiet_events = [{
            "event_id": f"SIM-{uuid.uuid4().hex}-0000",
            "username": "fictional_user_01",
            "event_type": "login_success",
            "simulated_source_id": "sim_src_01",
            "timestamp": "2026-01-15T09:00:00Z",
            "simulated": True,
        }]
        quiet_batch_id = str(uuid.uuid4())
        persist_detection_batch(self.batch_path, quiet_batch_id, quiet_events, [])
        result = persist_detection_evidence_set(
            self.evidence_path, self.batch_path, quiet_batch_id, [],
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        verified = verify_detection_evidence_set(
            self.evidence_path, result["evidence_set_id"], self.batch_path
        )
        self.assertEqual(verified["status"], "verified_replay_internal_digests_only")
        self.assertEqual(verified["replay_status"], "matched")
        self.assertEqual(verified["record_count"], 0)
        self.assertEqual(verified["event_count"], 1)
        self.assertEqual(verified["external_batch_comparison"], "matched")

    def test_replay_remains_available_without_external_batch_store(self):
        result = verify_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["external_batch_comparison"], "not_requested")

    def test_lists_metadata_without_claiming_verification(self):
        rows = list_detection_evidence_sets(self.evidence_path, limit=10)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "finalized")

    def test_unknown_envelope_field_is_rejected(self):
        envelope = get_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        changed = copy.deepcopy(envelope)
        changed["unexpected"] = True
        with self.assertRaises(ValueError):
            _validate_envelope(changed)

    def test_occupied_path_is_never_overwritten(self):
        occupied = Path(self.temp.name) / "occupied.sqlite"
        occupied.write_text("preserve-me", encoding="utf-8")
        with self.assertRaises(EvidenceStorePathOccupied):
            create_fresh_evidence_database(occupied)
        self.assertEqual(occupied.read_text(encoding="utf-8"), "preserve-me")

    def test_missing_external_batch_is_reported_not_fabricated(self):
        missing = Path(self.temp.name) / "missing.sqlite"
        result = verify_detection_evidence_set(
            self.evidence_path, self.evidence_set_id, missing
        )
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["external_batch_comparison"], "unavailable")

    def test_evidence_set_is_idempotent_for_identical_content(self):
        result = persist_detection_evidence_set(
            self.evidence_path, self.batch_path, self.batch_id, self.records,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        self.assertEqual(result["state"], "already_present")
        self.assertEqual(len(list_detection_evidence_sets(self.evidence_path)), 1)

    def test_invalid_replay_is_not_persisted(self):
        changed = copy.deepcopy(self.records)
        changed[0]["observations"]["event_count"] += 1
        with self.assertRaises(ValueError):
            persist_detection_evidence_set(
                self.evidence_path, self.batch_path, self.batch_id, changed,
                CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
            )
        self.assertEqual(len(list_detection_evidence_sets(self.evidence_path)), 1)


if __name__ == "__main__":
    unittest.main()
