"""Temporary-database tests for the additive Priority 3 evidence store."""
import json
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_initializer_refuses_existing_sqlite_sidecars_and_preserves_them(self):
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(sidecar=suffix), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "priority3-sidecar-test.sqlite"
                sidecar = Path(f"{path}{suffix}")
                sentinel = f"SYNTHETIC-SENTINEL-{suffix}"
                sidecar.write_text(sentinel, encoding="utf-8")

                with self.assertRaises(Priority3StoreError):
                    initialize_priority3_evidence_store(path)

                self.assertEqual(sidecar.read_text(encoding="utf-8"), sentinel)
                self.assertFalse(path.exists())

    def test_initializer_refuses_symlinked_sqlite_sidecar(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority3-sidecar-test.sqlite"
            target = Path(directory) / "sentinel-target"
            target.write_text("keep-me", encoding="utf-8")
            sidecar = Path(f"{path}-wal")
            try:
                sidecar.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is unavailable on this system")

            with self.assertRaises(Priority3StoreError):
                initialize_priority3_evidence_store(path)

            self.assertTrue(sidecar.is_symlink())
            self.assertEqual(target.read_text(encoding="utf-8"), "keep-me")
            self.assertFalse(path.exists())

    def test_failed_initialization_leaves_partial_database_for_inspection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority3-sidecar-test.sqlite"
            with patch(
                "app.priority3_evidence_store.sqlite3.connect",
                side_effect=sqlite3.OperationalError("synthetic initialization failure"),
            ):
                with self.assertRaises(Priority3StoreError):
                    initialize_priority3_evidence_store(path)

            self.assertTrue(path.is_file())
            self.assertEqual(path.stat().st_size, 0)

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
