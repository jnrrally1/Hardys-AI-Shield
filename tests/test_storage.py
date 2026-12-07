"""SQLite schema-v2 tests; every database is temporary and every record fictional."""

import sqlite3
import unittest
from pathlib import Path
from uuid import uuid4

from app import storage
from app.detections import (
    detect_account_lock_after_auth_failures, detect_multiple_account_failures,
    detect_repeated_failed_logins, detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests, detect_unusual_logins,
)
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.storage import (
    StorageError, get_alerts, get_events, initialize_database, insert_alerts,
    insert_events, store_analysis,
)


def event(kind="login_failed", username="fictional_user_01", second=0, source="sim_src_01"):
    return {
        "event_id": f"SIM-{uuid4().hex}-{second:04d}", "username": username,
        "event_type": kind, "simulated_source_id": source,
        "timestamp": f"2026-01-15T09:00:{second:02d}Z", "simulated": True,
    }


def alert(event_row, rule="AUTH-001", username=None, alert_id=None, **changes):
    result = {
        "alert_id": alert_id or f"ALERT-{uuid4().hex}",
        "username": username or event_row["username"], "rule_id": rule,
        "severity": "medium", "description": "Fictional simulated detection",
        "detection_timestamp": event_row["timestamp"],
        "related_event_ids": [event_row["event_id"]], "time_window_seconds": 300,
    }
    result.update(changes)
    return result


class SQLiteSchemaV2Tests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(__file__).parent / f".test-db-{uuid4().hex}"
        self.temp_dir.mkdir()
        self.path = self.temp_dir / "test.db"

    def tearDown(self):
        for path in self.temp_dir.iterdir():
            path.unlink()
        self.temp_dir.rmdir()

    def test_initialization_schema_constraints_and_foreign_keys(self):
        initialize_database(self.path)
        con = storage._connect(self.path)
        try:
            tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type=?", ("table",))}
            self.assertTrue({"security_events", "alerts", "alert_events", "dashboard_metadata"}.issubset(tables))
            self.assertEqual(con.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertIn("SIMULATED_SOURCE_ID", con.execute("SELECT sql FROM sqlite_master WHERE name='security_events'").fetchone()[0].upper())
            self.assertIn("RULE_ID", con.execute("SELECT sql FROM sqlite_master WHERE name='alerts'").fetchone()[0].upper())
        finally:
            con.close()

    def test_event_insert_retrieval_and_duplicate_rejection(self):
        row = event()
        insert_events([row], self.path)
        self.assertEqual(get_events(self.path)[0]["event_id"], row["event_id"])
        with self.assertRaises(StorageError):
            insert_events([row], self.path)
        self.assertEqual(len(get_events(self.path)), 1)

    def test_new_event_then_duplicate_rolls_back_the_whole_event_batch(self):
        original = event()
        insert_events([original], self.path)
        new_event = event(second=1)
        with self.assertRaises(StorageError):
            insert_events([new_event, original], self.path)
        self.assertEqual([item["event_id"] for item in get_events(self.path)], [original["event_id"]])

    def test_alert_insert_retrieval_and_duplicate_rejection(self):
        row = event()
        insert_events([row], self.path)
        record = alert(row, alert_id="ALERT-ONE")
        insert_alerts([record], self.path)
        self.assertEqual(get_alerts(self.path)[0]["rule_id"], "AUTH-001")
        with self.assertRaises(StorageError):
            insert_alerts([record], self.path)
        self.assertEqual(len(get_alerts(self.path)), 1)

    def test_direct_sql_constraints_reject_invalid_event_fields_and_alert_rule(self):
        initialize_database(self.path)
        con = storage._connect(self.path)
        try:
            valid_id = "SIM-" + uuid4().hex + "-0001"
            invalid_events = [
                (None, "fictional_user_01", "login_failed", "sim_src_01", "2026-01-15T09:00:00Z", 1),
                (valid_id, "   ", "login_failed", "sim_src_01", "2026-01-15T09:00:00Z", 1),
                (valid_id, "fictional_user_01", "unknown", "sim_src_01", "2026-01-15T09:00:00Z", 1),
                (valid_id, "fictional_user_01", "login_failed", "sim_src_99", "2026-01-15T09:00:00Z", 1),
                (valid_id, "fictional_user_01", "login_failed", "sim_src_01", "2026-99-99T09:00:00Z", 1),
                (valid_id, "fictional_user_01", "login_failed", "sim_src_01", "2026-01-15T09:00:00Z", 0),
            ]
            for row in invalid_events:
                with self.subTest(event=row), self.assertRaises(sqlite3.IntegrityError):
                    con.execute("INSERT INTO security_events VALUES (?, ?, ?, ?, ?, ?)", row)
                con.rollback()

            invalid_alerts = [
                (None, "fictional_user_01", "AUTH-001", "medium", "description", "2026-01-15T09:00:00Z", '["e"]'),
                ("A1", "fictional_user_99", "AUTH-001", "medium", "description", "2026-01-15T09:00:00Z", '["e"]'),
                ("A2", "fictional_user_01", "BAD-RULE", "medium", "description", "2026-01-15T09:00:00Z", '["e"]'),
                ("A3", "fictional_user_01", "AUTH-001", "urgent", "description", "2026-01-15T09:00:00Z", '["e"]'),
                ("A4", "fictional_user_01", "AUTH-001", "medium", " ", "2026-01-15T09:00:00Z", '["e"]'),
                ("A5", "fictional_user_01", "AUTH-001", "medium", "description", "2026-99-99T09:00:00Z", '["e"]'),
                ("A6", "fictional_user_01", "AUTH-001", "medium", "description", "2026-01-15T09:00:00Z", "[]"),
            ]
            for row in invalid_alerts:
                with self.subTest(alert=row), self.assertRaises(sqlite3.IntegrityError):
                    con.execute("INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)", row)
                con.rollback()
        finally:
            con.close()

    def test_foreign_keys_reject_missing_rows_and_composite_key_rejects_duplicate_links(self):
        row = event()
        insert_events([row], self.path)
        con = storage._connect(self.path)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)", ("NO-ALERT", row["event_id"]))
            con.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)", ("NO-ALERT", "NO-EVENT"))
            con.rollback()
            con.execute(
                "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("A-FK", row["username"], "AUTH-001", "medium", "simulated", "2026-01-15T09:00:00Z", '["%s"]' % row["event_id"]),
            )
            con.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)", ("A-FK", "NO-EVENT"))
            con.rollback()
            con.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)", ("A-FK", row["event_id"]))
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)", ("A-FK", row["event_id"]))
        finally:
            con.close()

    def test_rule_aware_relationships_accept_expected_contributors(self):
        cases = [
            ("AUTH-001", [("login_failed", "fictional_user_01")]),
        ]
        for rule, specs in cases:
            with self.subTest(rule=rule):
                rows = [event(kind, user, ix) for ix, (kind, user) in enumerate(specs)]
                insert_events(rows, self.path)
                latest = max(rows, key=lambda item: item["timestamp"])
                record = alert(latest, rule=rule, related_event_ids=[r["event_id"] for r in rows])
                insert_alerts([record], self.path)

        mfa_rows = [event("mfa_failed", second=i) for i in range(3)]
        store_analysis(mfa_rows, detect_repeated_mfa_failures(mfa_rows), self.path)
        reset_rows = [event("password_reset_requested", second=i) for i in range(3, 6)]
        store_analysis(reset_rows, detect_repeated_password_reset_requests(reset_rows), self.path)
        lock_rows = [event("login_failed", second=i, source=f"sim_src_0{1 + i % 2}") for i in range(6, 9)]
        lock_event = event("account_locked", second=10)
        lock_rows.append(lock_event)
        store_analysis(lock_rows, detect_account_lock_after_auth_failures(lock_rows), self.path)

        unusual = event("login_success", "fictional_user_01")
        unusual["timestamp"] = "2026-01-15T20:00:00Z"
        insert_events([unusual], self.path)
        unusual_alert = detect_unusual_logins([unusual], FICTIONAL_LOGIN_BASELINES_V1)[0]
        insert_alerts([unusual_alert], self.path)

    def test_rule_relationship_rejections(self):
        wrong = event("login_success")
        insert_events([wrong], self.path)
        with self.assertRaises(ValueError):
            insert_alerts([alert(wrong)], self.path)
        failed = event()
        insert_events([failed], self.path)
        with self.assertRaises(ValueError):
            insert_alerts([alert(failed, related_event_ids=[])], self.path)
        with self.assertRaises(ValueError):
            insert_alerts([alert(failed, rule="NOPE")], self.path)
        with self.assertRaises(ValueError):
            insert_alerts([alert(failed, related_event_ids=["SIM-" + "0" * 32 + "-0001"])], self.path)

    def test_alert_username_and_time_window_mismatches_are_rejected(self):
        failed = event()
        insert_events([failed], self.path)
        with self.assertRaises(ValueError):
            insert_alerts([alert(failed, username="fictional_user_02")], self.path)
        too_old = event(second=0)
        insert_events([too_old], self.path)
        with self.assertRaises(ValueError):
            insert_alerts([alert(too_old, detection_timestamp="2026-01-15T09:05:01Z", time_window_seconds=300)], self.path)

    def test_cross_account_rule_requires_three_accounts_one_source(self):
        rows = [
            event(username="fictional_user_01", second=0),
            event(username="fictional_user_02", second=1),
            event(username="fictional_user_03", second=2),
        ]
        insert_events(rows, self.path)
        batch_alert = alert(rows[-1], rule="AUTH-002", related_event_ids=[r["event_id"] for r in rows])
        insert_alerts([batch_alert], self.path)

    def test_partial_alert_batch_rolls_back(self):
        row = event()
        insert_events([row], self.path)
        insert_alerts([alert(row, alert_id="EXISTING")], self.path)
        batch = [alert(row, alert_id="NEW"), alert(row, alert_id="EXISTING")]
        with self.assertRaises(StorageError):
            insert_alerts(batch, self.path)
        self.assertEqual([item["alert_id"] for item in get_alerts(self.path)], ["EXISTING"])

    def test_analysis_event_and_alert_write_roll_back_together(self):
        original = event()
        insert_events([original], self.path)
        existing = alert(original, alert_id="EXISTS")
        insert_alerts([existing], self.path)
        new_row = event(second=1)
        with self.assertRaises(StorageError):
            store_analysis([new_row], [alert(new_row, alert_id="EXISTS")], self.path)
        self.assertEqual({row["event_id"] for row in get_events(self.path)}, {original["event_id"]})

    def test_detector_analysis_and_persistence(self):
        rows = [event(second=i) for i in range(3)]
        detections = detect_repeated_failed_logins(rows)
        self.assertEqual(detections[0]["rule_id"], "AUTH-001")
        stored = store_analysis(rows, detections, self.path)
        self.assertEqual(stored[0]["related_event_ids"], [row["event_id"] for row in rows])
        self.assertEqual(len(get_events(self.path)), 3)

    def test_auth002_persists_all_contributors_and_derived_distinct_account_count(self):
        rows = [
            event(username="fictional_user_01", second=0),
            event(username="fictional_user_01", second=1),
            event(username="fictional_user_02", second=2),
            event(username="fictional_user_03", second=3),
        ]
        alerts = detect_multiple_account_failures(rows)
        self.assertEqual(alerts[0]["distinct_account_count"], 3)
        self.assertEqual(alerts[0]["related_event_ids"], [row["event_id"] for row in rows])
        store_analysis(rows, alerts, self.path)
        stored = get_alerts(self.path)[0]
        self.assertEqual(stored["rule_id"], "AUTH-002")
        self.assertEqual(stored["related_event_ids"], [row["event_id"] for row in rows])
        self.assertEqual(stored["distinct_account_count"], 3)

    def test_auth002_storage_rejects_fewer_than_three_distinct_contributors(self):
        rows = [
            event(username="fictional_user_01", second=0),
            event(username="fictional_user_01", second=1),
            event(username="fictional_user_01", second=2),
            event(username="fictional_user_02", second=3),
        ]
        insert_events(rows, self.path)
        record = alert(
            rows[-1], rule="AUTH-002", related_event_ids=[row["event_id"] for row in rows],
            count=4, distinct_account_count=2,
        )
        with self.assertRaises(ValueError):
            insert_alerts([record], self.path)
        self.assertEqual(get_alerts(self.path), [])

    def test_auth002_storage_rejects_contributors_from_multiple_sources(self):
        rows = [
            event(username="fictional_user_01", second=0, source="sim_src_01"),
            event(username="fictional_user_02", second=1, source="sim_src_01"),
            event(username="fictional_user_03", second=2, source="sim_src_02"),
        ]
        insert_events(rows, self.path)
        record = alert(
            rows[-1], rule="AUTH-002", related_event_ids=[row["event_id"] for row in rows],
            count=3, distinct_account_count=3,
        )
        with self.assertRaises(ValueError):
            insert_alerts([record], self.path)

    def test_invalid_path_does_not_fall_back_to_default_database(self):
        for invalid in (123, ""):
            with self.subTest(invalid=invalid), self.assertRaises(StorageError):
                get_events(invalid)
        with self.assertRaises(StorageError):
            get_events(self.temp_dir)

    def test_reopening_preserves_temp_database_records(self):
        row = event()
        insert_events([row], self.path)
        reopened = self.path
        self.assertEqual(get_events(reopened)[0]["event_id"], row["event_id"])


if __name__ == "__main__":
    unittest.main()
