"""Atomic persistence, exact membership, and legacy-history tests."""

import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from app.detection_batches import (\n    BATCH_TRIGGER_DEFINITIONS,
    BatchConflict,
    BatchIntegrityError,
    BatchNotFound,
    BatchStoreError,
    create_fresh_batch_database,
    get_detection_batch,
    inspect_legacy_batch_history,
    persist_detection_batch,
)
from app.storage import initialize_database


BATCH_ID = "00000000-0000-4000-8000-000000000011"


def make_events():
    return [
        {
            "event_id": f"SIM-{number:032x}-0000",
            "username": "fictional_user_01",
            "event_type": "login_failed",
            "simulated_source_id": "sim_src_01",
            "timestamp": f"2026-01-15T09:00:0{number}Z",
            "simulated": True,
        }
        for number in (1, 2, 3)
    ]


def make_alert(events, alert_id=None):
    return {
        "alert_id": alert_id or str(uuid.UUID("00000000-0000-4000-8000-000000000099")),
        "username": "fictional_user_01",
        "rule_id": "AUTH-001",
        "severity": "medium",
        "count": 3,
        "related_event_ids": [event["event_id"] for event in events],
        "detection_timestamp": "2026-01-15T09:00:03Z",
        "time_window_seconds": 300,
        "message": "3 simulated failed logins for fictional_user_01",
    }


class PersistentBatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ai-shield-batch-write-")
        self.path = Path(self.temp.name) / "batches.sqlite3"
        create_fresh_batch_database(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_atomic_persist_and_exact_retrieval(self):
        events = make_events()
        summary = persist_detection_batch(
            self.path, BATCH_ID, events, [make_alert(events)],
            created_at="2026-01-15T09:01:00Z",
        )
        self.assertEqual(summary["state"], "finalized")
        self.assertEqual(summary["event_count"], 3)
        self.assertEqual(summary["alert_count"], 1)
        batch = get_detection_batch(self.path, BATCH_ID)
        self.assertEqual(batch["events"], sorted(events, key=lambda e: (e["timestamp"], e["event_id"])))
        self.assertEqual(batch["alerts"][0]["related_event_ids"], make_alert(events)["related_event_ids"])
        self.assertEqual(batch["provenance_status"], "locally_recorded_integrity_checked_not_authenticated")

    def test_empty_batch_is_a_finalized_detection_run(self):
        result = persist_detection_batch(
            self.path, BATCH_ID, [], [], created_at="2026-01-15T09:01:00Z"
        )
        self.assertEqual((result["event_count"], result["alert_count"]), (0, 0))
        self.assertEqual(get_detection_batch(self.path, BATCH_ID)["events"], [])

    def test_alert_cannot_reference_an_event_outside_the_batch(self):
        events = make_events()
        alert = make_alert(events)
        alert["related_event_ids"][-1] = "SIM-" + "f" * 32 + "-0000"
        with self.assertRaises(ValueError):
            persist_detection_batch(self.path, BATCH_ID, events, [alert])
        con = sqlite3.connect(self.path)
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM detection_batches").fetchone()[0], 0)
            self.assertEqual(con.execute("SELECT count(*) FROM security_events").fetchone()[0], 0)
        finally:
            con.close()

    def test_sql_conflict_rolls_back_batch_and_prior_inserts(self):
        events = make_events()
        con = sqlite3.connect(self.path)
        try:
            con.execute(
                "INSERT INTO security_events(event_id,username,event_type,simulated_source_id,timestamp,simulated) VALUES(?,?,?,?,?,1)",
                (events[0]["event_id"], events[0]["username"], events[0]["event_type"],
                 events[0]["simulated_source_id"], events[0]["timestamp"]),
            )
            con.commit()
        finally:
            con.close()
        with self.assertRaises(BatchConflict):
            persist_detection_batch(self.path, BATCH_ID, events, [make_alert(events)])
        con = sqlite3.connect(self.path)
        try:
            self.assertEqual(con.execute("SELECT count(*) FROM detection_batches").fetchone()[0], 0)
            self.assertEqual(con.execute("SELECT count(*) FROM security_events").fetchone()[0], 1)
            self.assertEqual(con.execute("SELECT count(*) FROM alerts").fetchone()[0], 0)
        finally:
            con.close()

    def test_batch_id_cannot_be_reused(self):
        persist_detection_batch(self.path, BATCH_ID, [], [])
        with self.assertRaises(BatchConflict):
            persist_detection_batch(self.path, BATCH_ID, [], [])

    def test_event_and_alert_ids_cannot_be_reused_across_batches(self):
        events = make_events()
        persist_detection_batch(self.path, BATCH_ID, events, [make_alert(events)])
        second_id = "00000000-0000-4000-8000-000000000012"
        with self.assertRaises(BatchConflict):
            persist_detection_batch(self.path, second_id, events, [])

    def test_unknown_batch_is_not_reported_as_empty(self):
        with self.assertRaises(BatchNotFound):
            get_detection_batch(self.path, BATCH_ID)

    def test_finalized_source_events_alerts_and_links_are_immutable(self):
        events = make_events()
        alert = make_alert(events)
        persist_detection_batch(self.path, BATCH_ID, events, [alert])
        con = sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute(
                    "UPDATE security_events SET username='fictional_user_02' WHERE event_id=?",
                    (events[0]["event_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute(
                    "DELETE FROM alerts WHERE alert_id=?",
                    (alert["alert_id"],),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute(
                    "DELETE FROM alert_events WHERE alert_id=? AND event_id=?",
                    (alert["alert_id"], events[0]["event_id"]),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute(
                    "INSERT INTO alert_events(alert_id,event_id) VALUES(?,?)",
                    (alert["alert_id"], "SIM-" + "f" * 32 + "-0000"),
                )
        finally:
            con.close()

    def test_changed_persisted_event_is_detected_by_digest(self):
        events = make_events()
        persist_detection_batch(self.path, BATCH_ID, events, [make_alert(events)])
        con = sqlite3.connect(self.path)
        try:
            # Simulate a privileged file/database editor bypassing ordinary
            # application protections, then restore the exact trigger definition.
            trigger = BATCH_TRIGGER_DEFINITIONS["batch_events_protect_finalized_source_update"]
            con.execute("DROP TRIGGER batch_events_protect_finalized_source_update")
            con.execute(
                "UPDATE security_events SET timestamp='2026-01-15T09:00:04Z' WHERE event_id=?",
                (events[0]["event_id"],),
            )
            con.execute(trigger)
            con.commit()
        finally:
            con.close()
        with self.assertRaises(BatchIntegrityError):
            get_detection_batch(self.path, BATCH_ID)


class LegacyBatchHistoryTests(unittest.TestCase):
    def test_schema_v2_history_is_read_only_and_unverifiable(self):
        with tempfile.TemporaryDirectory(prefix="ai-shield-legacy-") as folder:
            path = Path(folder) / "legacy-v2.sqlite3"
            initialize_database(path)
            before = path.read_bytes()
            report = inspect_legacy_batch_history(path)
            self.assertEqual(report["schema_version"], 2)
            self.assertEqual(report["batch_membership"], "unknown_unverifiable")
            self.assertFalse(report["migration_performed"])
            self.assertFalse(report["retrospective_batch_ids_assigned"])
            self.assertEqual(path.read_bytes(), before)

    def test_batch_history_inspector_rejects_unrecognized_database(self):
        with tempfile.TemporaryDirectory(prefix="ai-shield-not-v2-") as folder:
            path = Path(folder) / "other.sqlite3"
            sqlite3.connect(path).close()
            with self.assertRaises(BatchStoreError):
                inspect_legacy_batch_history(path)


if __name__ == "__main__":
    unittest.main()
