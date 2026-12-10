"""Temporary-database tests for the additive Priority 3 evidence store."""
import json
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from app.priority3_dispatch import detect_all_priority3_rules
from app.priority3_evidence_store import (
    Priority3StoreError, initialize_priority3_evidence_store,
    persist_priority3_evidence_set, get_priority3_evidence_set,
    verify_priority3_evidence_set,
)
from app.priority3_reviewer_dashboard import priority3_reviewer_view
from app.priority3_synthetic_scenarios import build_priority3_scenarios


class Priority3EvidenceStoreTests(unittest.TestCase):
    def test_round_trip_and_read_only_reviewer(self):
        scenario = build_priority3_scenarios()[0]
        events = scenario["events"]
        alerts = detect_all_priority3_rules(events)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority3-test.sqlite"
            created = initialize_priority3_evidence_store(path)
            self.assertEqual(created["state"], "created")
            saved = persist_priority3_evidence_set(path, events, alerts)
            self.assertEqual(saved["state"], "finalized")
            record = get_priority3_evidence_set(path, saved["evidence_set_id"])
            self.assertEqual(record["events"], sorted(events, key=lambda e: (e["timestamp"], e["event_id"])))
            verification = verify_priority3_evidence_set(path, saved["evidence_set_id"])
            self.assertEqual(verification["status"], "verified_internal_integrity_and_replay")
            self.assertEqual(verification["authenticity"], "unavailable")
            self.assertEqual(verification["authorization"], "unavailable")
            self.assertEqual(verification["provenance"], "not_established")
            view = priority3_reviewer_view(path)
            self.assertTrue(view["read_only"])
            self.assertEqual(view["items"][0]["verification_status"], "verified_internal_integrity_and_replay")

    def test_existing_file_is_never_overwritten_or_migrated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "already-there.sqlite"
            path.write_bytes(b"keep-me")
            with self.assertRaises(Priority3StoreError):
                initialize_priority3_evidence_store(path)
            self.assertEqual(path.read_bytes(), b"keep-me")

    def test_alert_mismatch_is_rejected_before_persistence(self):
        scenario = build_priority3_scenarios()[0]
        events = scenario["events"]
        alerts = detect_all_priority3_rules(events)
        altered = [dict(alert) for alert in alerts]
        altered[0]["message"] = "fabricated"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority3-test.sqlite"
            initialize_priority3_evidence_store(path)
            with self.assertRaises(Priority3StoreError):
                persist_priority3_evidence_set(path, events, altered)

    def test_tampered_record_is_reported_invalid(self):
        scenario = build_priority3_scenarios()[0]
        events = scenario["events"]
        alerts = detect_all_priority3_rules(events)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority3-test.sqlite"
            initialize_priority3_evidence_store(path)
            saved = persist_priority3_evidence_set(path, events, alerts)
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute(
                    "UPDATE priority3_evidence_sets SET alerts_json=? WHERE evidence_set_id=?",
                    (json.dumps([]), saved["evidence_set_id"]),
                )
            result = verify_priority3_evidence_set(path, saved["evidence_set_id"])
            self.assertEqual(result["status"], "invalid")


if __name__ == "__main__":
    unittest.main()
