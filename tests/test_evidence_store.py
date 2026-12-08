"""Schema-v4 evidence-store tests; all fixtures are fictional simulated data."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app.detection_batches import create_fresh_batch_database, persist_detection_batch
from app.evidence_store import (
    EvidenceStoreError,
    TRIGGERS,
    EvidenceStorePathOccupied,
    create_fresh_evidence_database,
    persist_detection_evidence_set,
    verify_evidence_database,
    verify_persisted_evidence_set,
)
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1

CONFIG = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}
BATCH_ID = "00000000-0000-4000-8000-000000000041"


def event(number=1, **changes):
    value = {
        "event_id": f"SIM-{number:032x}-0000",
        "username": "fictional_user_01",
        "event_type": "login_success",
        "simulated_source_id": "sim_src_03",
        "timestamp": "2026-01-15T20:00:00Z",
        "simulated": True,
    }
    value.update(changes)
    return value


def sample_events():
    rows = []
    def add(username, kind, stamp, source="sim_src_01"):
        rows.append({
            "event_id": f"SIM-{len(rows) + 1:032x}-0000",
            "username": username, "event_type": kind,
            "simulated_source_id": source,
            "timestamp": f"2026-01-15T{stamp}Z", "simulated": True,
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


class PersistedEvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ai-shield-stage653-")
        self.root = Path(self.temp.name)
        self.batch_path = self.root / "batch.sqlite3"
        self.evidence_path = self.root / "evidence.sqlite3"
        create_fresh_batch_database(self.batch_path)
        persist_detection_batch(self.batch_path, BATCH_ID, sample_events(), [])
        create_fresh_evidence_database(self.evidence_path)

    def tearDown(self):
        self.temp.cleanup()

    def persist(self):
        return persist_detection_evidence_set(
            self.evidence_path, self.batch_path, BATCH_ID,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )

    def test_fresh_store_has_verified_schema_v4(self):
        verify_evidence_database(self.evidence_path)
        connection = sqlite3.connect(self.evidence_path)
        try:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)
        finally:
            connection.close()

    def test_existing_path_is_never_overwritten(self):
        before = self.evidence_path.read_bytes()
        with self.assertRaises(EvidenceStorePathOccupied):
            create_fresh_evidence_database(self.evidence_path)
        self.assertEqual(self.evidence_path.read_bytes(), before)

    def test_persisted_envelope_replays_and_matches_source_batch(self):
        saved = self.persist()
        result = verify_persisted_evidence_set(
            self.evidence_path, saved["evidence_set_id"], self.batch_path
        )
        self.assertEqual(result["status"], "replay_matched_internal_consistency_only")
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["external_batch_comparison"], "matched")
        self.assertEqual(saved["evidence_record_count"], 6)
        self.assertEqual(result["authenticity_status"], "unavailable")
        self.assertEqual(result["provenance_status"], "not_established")

    def test_replay_works_without_external_batch_file(self):
        saved = self.persist()
        result = verify_persisted_evidence_set(self.evidence_path, saved["evidence_set_id"])
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["external_batch_comparison"], "not_requested")

    def test_envelope_tampering_is_detected(self):
        saved = self.persist()
        connection = sqlite3.connect(self.evidence_path)
        try:
            connection.execute("DROP TRIGGER detection_evidence_sets_no_update")
            stored = connection.execute(
                "SELECT canonical_envelope FROM detection_evidence_sets WHERE evidence_set_id=?",
                (saved["evidence_set_id"],),
            ).fetchone()[0]
            altered = json.loads(stored)
            altered["evidence_records"][0]["display_message"] += " altered"
            connection.execute(
                "UPDATE detection_evidence_sets SET canonical_envelope=? WHERE evidence_set_id=?",
                (json.dumps(altered, sort_keys=True, separators=(",", ":")), saved["evidence_set_id"]),
            )
            connection.execute(TRIGGERS["detection_evidence_sets_no_update"])
            connection.commit()
        finally:
            connection.close()
        result = verify_persisted_evidence_set(self.evidence_path, saved["evidence_set_id"])
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["evidence_integrity_status"], "mismatch")

    def test_duplicate_batch_evidence_is_rejected_without_replacement(self):
        self.persist()
        with self.assertRaises(EvidenceStoreError):
            self.persist()
        result = verify_persisted_evidence_set(self.evidence_path, self.persist_id())
        self.assertEqual(result["replay_status"], "matched")

    def persist_id(self):
        connection = sqlite3.connect(self.evidence_path)
        try:
            return connection.execute("SELECT evidence_set_id FROM detection_evidence_sets").fetchone()[0]
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
