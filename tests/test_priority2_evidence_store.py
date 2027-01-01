"""Tests for isolated Priority 2 evidence persistence and reviewer summaries."""
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.priority2_detections import detect_sql_injection_indicators
from app.priority2_evidence_store import (
    Priority2StoreError, get_priority2_evidence_set,
    initialize_priority2_evidence_store, persist_priority2_evidence_set,
    verify_priority2_evidence_set, list_priority2_evidence_sets,
)
from app.priority2_reviewer_dashboard import priority2_reviewer_view

BASE = "2026-12-01T10:00:00Z"


def web_event(number=1, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001", "event_version": 3,
        "event_type": "web_request_observed", "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01", "timestamp": BASE, "simulated": True,
        "request_ref": f"SIMREF-req{number:08d}", "endpoint_class": "login",
        "http_method": "POST", "path_class": "known", "pattern_codes": ["sqli"],
        "origin_class": "same_site", "csrf_decision": "passed",
        "request_shape": "well_formed", "response_class": "client_error", **changes,
    }


class Priority2EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "priority2.db"
        initialize_priority2_evidence_store(self.path)

    def test_persists_only_after_independent_replay_and_round_trips(self):
        events = [web_event()]
        alerts = detect_sql_injection_indicators(events)
        saved = persist_priority2_evidence_set(self.path, events, alerts)
        self.assertEqual(saved["state"], "finalized")
        loaded = get_priority2_evidence_set(self.path, saved["evidence_set_id"])
        self.assertEqual(loaded["events"], events)
        self.assertEqual(loaded["alerts"], alerts)
        self.assertEqual(verify_priority2_evidence_set(self.path, saved["evidence_set_id"])["status"],
                         "verified_internal_integrity_and_replay")

    def test_rejects_missing_or_tampered_alert_evidence(self):
        with self.assertRaises(Priority2StoreError):
            persist_priority2_evidence_set(self.path, [web_event()], [])
        alert = detect_sql_injection_indicators([web_event()])[0]
        alert["message"] = "tampered"
        with self.assertRaises(Priority2StoreError):
            persist_priority2_evidence_set(self.path, [web_event()], [alert])

    def test_duplicate_persistence_is_idempotent(self):
        events = [web_event()]
        alerts = detect_sql_injection_indicators(events)
        first = persist_priority2_evidence_set(self.path, events, alerts)
        second = persist_priority2_evidence_set(self.path, events, alerts)
        self.assertEqual(first["evidence_set_id"], second["evidence_set_id"])
        self.assertEqual(second["state"], "already_present")

    def test_initializer_refuses_existing_file_and_does_not_change_it(self):
        before = self.path.read_bytes()
        with self.assertRaises(Priority2StoreError):
            initialize_priority2_evidence_store(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_initializer_refuses_existing_sqlite_sidecars_and_preserves_them(self):
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(sidecar=suffix), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "priority2-sidecar-test.db"
                sidecar = Path(f"{path}{suffix}")
                sentinel = f"SYNTHETIC-SENTINEL-{suffix}"
                sidecar.write_text(sentinel, encoding="utf-8")

                with self.assertRaises(Priority2StoreError):
                    initialize_priority2_evidence_store(path)

                self.assertEqual(sidecar.read_text(encoding="utf-8"), sentinel)
                self.assertFalse(path.exists())

    def test_initializer_refuses_symlinked_sqlite_sidecar(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority2-sidecar-test.db"
            target = Path(directory) / "sentinel-target"
            target.write_text("keep-me", encoding="utf-8")
            sidecar = Path(f"{path}-wal")
            try:
                sidecar.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is unavailable on this system")

            with self.assertRaises(Priority2StoreError):
                initialize_priority2_evidence_store(path)

            self.assertTrue(sidecar.is_symlink())
            self.assertEqual(target.read_text(encoding="utf-8"), "keep-me")
            self.assertFalse(path.exists())

    def test_failed_initialization_leaves_partial_database_for_inspection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "priority2-sidecar-test.db"
            with patch(
                "app.priority2_evidence_store.sqlite3.connect",
                side_effect=sqlite3.OperationalError("synthetic initialization failure"),
            ):
                with self.assertRaises(Priority2StoreError):
                    initialize_priority2_evidence_store(path)

            self.assertTrue(path.is_file())
            self.assertEqual(path.stat().st_size, 0)

    def test_reader_detects_database_content_tampering(self):
        saved = persist_priority2_evidence_set(self.path, [web_event()],
                                                detect_sql_injection_indicators([web_event()]))
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("UPDATE priority2_evidence_sets SET alerts_json='[]'")
        self.assertEqual(verify_priority2_evidence_set(self.path, saved["evidence_set_id"])["status"],
                         "invalid")

    def test_reviewer_view_is_read_only_and_reports_limits(self):
        events = [web_event()]
        saved = persist_priority2_evidence_set(self.path, events, detect_sql_injection_indicators(events))
        before = self.path.read_bytes()
        view = priority2_reviewer_view(self.path)
        self.assertTrue(view["read_only"])
        self.assertEqual(view["items"][0]["verification_status"], "verified_internal_integrity_and_replay")
        self.assertEqual(view["items"][0]["authenticity"], "unavailable")
        self.assertEqual(view["items"][0]["provenance"], "not_established")
        self.assertEqual(self.path.read_bytes(), before)

    def test_list_bounds_are_strict(self):
        with self.assertRaises(Priority2StoreError):
            list_priority2_evidence_sets(self.path, limit=True)


if __name__ == "__main__":
    unittest.main()
