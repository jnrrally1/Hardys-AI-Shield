"""Dashboard verification tests use temporary schema-v2 databases only."""

import json
import re
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from app.dashboard_data import (
    FreshDatabaseRequired, create_dashboard_database_explicitly, dashboard_marker_path,
    daily_activity, event_records_for_alert, generate_and_store_sample_batch,
    load_dashboard_records, prepare_dashboard_database, severity_totals,
    verified_simulated_alerts,
)
from app.detections import detect_multiple_account_failures
from app.simulator import generate_sample_events
from app.storage import (
    DASHBOARD_SCHEMA_VERSION, DatabasePathOccupied, EXPECTED_TABLE_DEFINITIONS,
    StorageError, get_alerts, get_events, initialize_database, store_analysis,
)


def fixture_event(event_id="SIM-test-0001", simulated=1, event_type="login_failed", username="fictional_user_01"):
    return {"event_id": event_id, "username": username, "event_type": event_type,
            "simulated_source_id": "sim_src_01", "timestamp": "2026-01-15T09:00:00Z", "simulated": simulated}


def fixture_alert(event_id="SIM-test-0001", **changes):
    result = {"alert_id": "A-1", "rule_id": "AUTH-001", "username": "fictional_user_01",
              "severity": "medium", "detection_timestamp": "2026-01-15T09:01:00Z",
              "related_event_ids": [event_id]}
    result.update(changes)
    return result


def auth002_event(index, username, seconds, source="sim_src_01"):
    base = datetime(2026, 1, 15, 9, 0, 0, tzinfo=timezone.utc)
    return {
        "event_id": f"SIM-{index:032x}-0001",
        "username": username,
        "event_type": "login_failed",
        "simulated_source_id": source,
        "timestamp": (base + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


class DashboardDataTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(__file__).parent / f".test-db-{uuid4().hex}"
        self.temp.mkdir()
        self.path = self.temp / "shield-v2.db"

    def tearDown(self):
        for path in self.temp.iterdir():
            path.unlink()
        self.temp.rmdir()

    def test_explicit_creation_verification_and_sample_batches(self):
        create_dashboard_database_explicitly(self.path)
        self.assertEqual(prepare_dashboard_database(self.path), self.path)
        generate_and_store_sample_batch(self.path)
        generate_and_store_sample_batch(self.path)
        self.assertEqual(len(get_events(self.path)), 6)
        self.assertEqual(len(get_alerts(self.path)), 2)

    def test_explicit_setup_refuses_any_existing_file(self):
        self.path.write_bytes(b"preserve this")
        with self.assertRaises(FreshDatabaseRequired):
            create_dashboard_database_explicitly(self.path)
        self.assertEqual(self.path.read_bytes(), b"preserve this")

    def test_setup_refuses_existing_marker_and_sqlite_sidecars(self):
        marker = dashboard_marker_path(self.path)
        marker.write_bytes(b"preserve marker")
        with self.assertRaises(FreshDatabaseRequired):
            create_dashboard_database_explicitly(self.path)
        self.assertEqual(marker.read_bytes(), b"preserve marker")
        marker.unlink()

        sidecar = Path(f"{self.path}-wal")
        sidecar.write_bytes(b"preserve sidecar")
        with self.assertRaises(FreshDatabaseRequired):
            create_dashboard_database_explicitly(self.path)
        self.assertEqual(sidecar.read_bytes(), b"preserve sidecar")
        self.assertFalse(self.path.exists())
        self.assertFalse(marker.exists())

    def test_setup_race_does_not_overwrite_database_or_leave_our_marker(self):
        existing_bytes = b"database created by another local process"

        def simulate_competing_creator(path, database_id):
            Path(path).write_bytes(existing_bytes)
            raise DatabasePathOccupied("occupied")

        with patch("app.dashboard_data.create_fresh_dashboard_database", side_effect=simulate_competing_creator):
            with self.assertRaises(FreshDatabaseRequired):
                create_dashboard_database_explicitly(self.path)
        self.assertEqual(self.path.read_bytes(), existing_bytes)
        self.assertFalse(dashboard_marker_path(self.path).exists())

    def test_setup_failure_leaves_partial_files_untouched_and_refuses_reuse(self):
        partial_bytes = b"partial database left for operator recovery"

        def simulate_partial_creation(path, database_id):
            Path(path).write_bytes(partial_bytes)
            raise StorageError("simulated setup failure")

        with patch("app.dashboard_data.create_fresh_dashboard_database", side_effect=simulate_partial_creation):
            with self.assertRaises(FreshDatabaseRequired):
                create_dashboard_database_explicitly(self.path)
        marker = dashboard_marker_path(self.path)
        self.assertEqual(self.path.read_bytes(), partial_bytes)
        self.assertTrue(marker.exists())
        before_marker = marker.read_bytes()
        with self.assertRaises(FreshDatabaseRequired):
            create_dashboard_database_explicitly(self.path)
        self.assertEqual(self.path.read_bytes(), partial_bytes)
        self.assertEqual(marker.read_bytes(), before_marker)

    def test_old_schema_is_rejected_read_only(self):
        connection = sqlite3.connect(self.path)
        try:
            connection.execute("CREATE TABLE security_events (event_id TEXT PRIMARY KEY, username TEXT, event_type TEXT, timestamp TEXT, simulated INTEGER)")
            connection.execute("CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, username TEXT, severity TEXT, description TEXT, detection_timestamp TEXT, related_event_ids TEXT)")
            connection.execute("CREATE TABLE alert_events (alert_id TEXT, event_id TEXT)")
            connection.execute("CREATE TABLE dashboard_metadata (singleton INTEGER PRIMARY KEY, database_id TEXT, schema_version INTEGER)")
            connection.execute("INSERT INTO security_events VALUES ('legacy-event', 'fictional_user_01', 'login_failed', '2026-01-15T09:00:00Z', 1)")
            connection.commit()
        finally:
            connection.close()
        marker = dashboard_marker_path(self.path)
        marker.write_text(json.dumps({"database_id": str(uuid4()), "schema_version": 1}), encoding="utf-8")
        before = self.path.read_bytes()
        with self.assertRaises(FreshDatabaseRequired):
            prepare_dashboard_database(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_missing_database_with_existing_marker_is_rejected_without_changes(self):
        marker = dashboard_marker_path(self.path)
        marker.write_text(json.dumps({"database_id": str(uuid4()), "schema_version": 2}), encoding="utf-8")
        before = marker.read_bytes()
        with self.assertRaises(FreshDatabaseRequired):
            prepare_dashboard_database(self.path)
        self.assertFalse(self.path.exists())
        self.assertEqual(marker.read_bytes(), before)

    def test_schema_verifier_rejects_weakened_v2_definitions_read_only(self):
        timestamp_check = "length(timestamp) = 20 AND substr(timestamp, 11, 1) = 'T' AND substr(timestamp, -1) = 'Z' AND strftime('%Y-%m-%dT%H:%M:%SZ', timestamp) IS NOT NULL AND strftime('%Y-%m-%dT%H:%M:%SZ', timestamp) = timestamp"
        alert_timestamp_check = timestamp_check.replace("timestamp", "detection_timestamp")
        schema_variants = {
            "severity": ("alerts", "severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical'))", "severity TEXT NOT NULL CHECK (length(trim(severity)) > 0)"),
            "event_timestamp": ("security_events", f"CHECK ({timestamp_check})", "CHECK (length(timestamp) > 0)"),
            "alert_timestamp": ("alerts", f"CHECK ({alert_timestamp_check})", "CHECK (length(detection_timestamp) > 0)"),
            "event_type": ("security_events", "event_type IN ('login_failed', 'login_success', 'mfa_failed', 'password_reset_requested', 'account_locked')", "event_type IN ('login_failed')"),
            "event_username": ("security_events", "'fictional_user_05'", "'fictional_user_removed'"),
            "alert_username": ("alerts", "'fictional_user_05'", "'fictional_user_removed'"),
            "source_id": ("security_events", "'sim_src_03'", "'sim_src_removed'"),
            "rule_id": ("alerts", "rule_id TEXT NOT NULL CHECK (rule_id IN ('AUTH-001', 'AUTH-002', 'AUTH-003', 'ACCOUNT-001', 'ACCOUNT-002', 'ACCOUNT-003'))", "rule_id TEXT NOT NULL CHECK (length(trim(rule_id)) > 0)"),
            "association_primary_key": ("alert_events", "PRIMARY KEY (alert_id, event_id)", "CHECK (length(alert_id) > 0)"),
            "association_foreign_key": ("alert_events", "REFERENCES security_events(event_id) ON DELETE RESTRICT", "CHECK (length(event_id) > 0)"),
            "alert_foreign_key": ("alert_events", "REFERENCES alerts(alert_id) ON DELETE CASCADE", "CHECK (length(alert_id) > 0)"),
            "case_sensitive_account_value": ("security_events", "'fictional_user_01'", "'FICTIONAL_USER_01'"),
        }
        for index, (label, (table, old, new)) in enumerate(schema_variants.items()):
            with self.subTest(weakened=label):
                db_path = self.temp / f"weak-{index}.db"
                marker_path = dashboard_marker_path(db_path)
                database_id = str(uuid4())
                definitions = dict(EXPECTED_TABLE_DEFINITIONS)
                definitions[table] = definitions[table].replace(old, new)
                self.assertNotEqual(definitions[table], EXPECTED_TABLE_DEFINITIONS[table])
                con = sqlite3.connect(db_path)
                try:
                    for ddl in definitions.values():
                        con.execute(ddl)
                    con.execute(
                        "INSERT INTO dashboard_metadata VALUES (?, ?, ?)",
                        (1, database_id, DASHBOARD_SCHEMA_VERSION),
                    )
                    con.commit()
                finally:
                    con.close()
                marker_path.write_text(json.dumps({"database_id": database_id, "schema_version": 2}), encoding="utf-8")
                before = db_path.read_bytes()
                from app.storage import verify_dashboard_database
                with self.assertRaises(StorageError):
                    verify_dashboard_database(db_path, marker_path)
                self.assertEqual(db_path.read_bytes(), before)

    def test_failed_integrity_check_is_read_only(self):
        self.path.write_bytes(b"not a SQLite database")
        marker = dashboard_marker_path(self.path)
        marker.write_text(json.dumps({"database_id": str(uuid4()), "schema_version": 2}), encoding="utf-8")
        before = self.path.read_bytes()
        with self.assertRaises(FreshDatabaseRequired):
            prepare_dashboard_database(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_empty_database_dashboard_data_and_missing_investigation_event(self):
        create_dashboard_database_explicitly(self.path)
        events, alerts = load_dashboard_records(self.path)
        self.assertEqual((events, alerts), ([], []))
        self.assertEqual(event_records_for_alert({"related_event_ids": ["missing"]}, events), [])

    def test_streamlit_configuration_is_loopback_only_and_telemetry_disabled(self):
        config = (Path(__file__).parents[1] / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        self.assertIn('address = "127.0.0.1"', config)
        self.assertIn("gatherUsageStats = false", config)

    def test_simulator_uses_contract_ids_and_fixed_canonical_utc_timestamps(self):
        events = generate_sample_events()
        self.assertEqual(
            [item["timestamp"] for item in events],
            ["2026-01-15T09:00:00Z", "2026-01-15T09:00:01Z", "2026-01-15T09:00:02Z"],
        )
        self.assertTrue(all(re.fullmatch(r"SIM-[0-9a-f]{32}-[0-9]{4}", item["event_id"]) for item in events))

    def test_missing_malformed_stale_and_mismatched_markers_are_rejected_read_only(self):
        create_dashboard_database_explicitly(self.path)
        marker = dashboard_marker_path(self.path)
        for content in (None, "not json", json.dumps({"database_id": "bad", "schema_version": 2}),
                        json.dumps({"database_id": str(uuid4()), "schema_version": 2}),
                        json.dumps({"database_id": json.loads(marker.read_text())["database_id"], "schema_version": 1})):
            if content is None:
                marker.unlink(missing_ok=True)
            else:
                marker.write_text(content, encoding="utf-8")
            before = self.path.read_bytes()
            with self.assertRaises(FreshDatabaseRequired):
                prepare_dashboard_database(self.path)
            self.assertEqual(self.path.read_bytes(), before)

    def test_alerts_missing_non_simulated_or_wrong_type_contributors_are_excluded(self):
        events = [fixture_event(), fixture_event("SIM-real-0001", simulated=0),
                  fixture_event("SIM-success-0001", event_type="login_success")]
        alerts = [fixture_alert(), fixture_alert("missing", alert_id="A-missing"),
                  fixture_alert("SIM-real-0001", alert_id="A-real"),
                  fixture_alert("SIM-success-0001", alert_id="A-type")]
        verified, excluded = verified_simulated_alerts(alerts, events)
        self.assertEqual([item["alert_id"] for item in verified], ["A-1"])
        self.assertEqual(excluded, 3)

    def test_only_verified_alerts_contribute_to_severity_and_history(self):
        event = fixture_event()
        alerts = [fixture_alert(), fixture_alert("missing", alert_id="A-bad", severity="critical")]
        verified, _ = verified_simulated_alerts(alerts, [event])
        self.assertEqual(severity_totals(verified), {"low": 0, "medium": 1, "high": 0, "critical": 0})
        activity, skipped = daily_activity([event], verified)
        self.assertEqual(activity[0]["alerts"], 1)
        self.assertEqual(skipped, 0)

    def test_dashboard_rejects_auth002_with_fewer_than_three_distinct_accounts(self):
        events = [
            fixture_event("SIM-account-1", username="fictional_user_01"),
            fixture_event("SIM-account-2", username="fictional_user_02"),
        ]
        alert = fixture_alert(
            "SIM-account-1", rule_id="AUTH-002", related_event_ids=[event["event_id"] for event in events],
            distinct_account_count=2,
        )
        verified, excluded = verified_simulated_alerts([alert], events)
        self.assertEqual(verified, [])
        self.assertEqual(excluded, 1)

    def test_dashboard_rejects_auth002_contributors_from_multiple_sources(self):
        events = [
            fixture_event("SIM-account-1", username="fictional_user_01"),
            fixture_event("SIM-account-2", username="fictional_user_02"),
            fixture_event("SIM-account-3", username="fictional_user_03"),
        ]
        events[2]["simulated_source_id"] = "sim_src_02"
        alert = fixture_alert(
            "SIM-account-1", rule_id="AUTH-002", related_event_ids=[event["event_id"] for event in events],
            distinct_account_count=3,
        )
        verified, excluded = verified_simulated_alerts([alert], events)
        self.assertEqual(verified, [])
        self.assertEqual(excluded, 1)

    def test_auth002_storage_and_dashboard_integration(self):
        create_dashboard_database_explicitly(self.path)
        events = [
            auth002_event(1, "fictional_user_01", 0),
            auth002_event(2, "fictional_user_02", 1),
            auth002_event(3, "fictional_user_03", 2),
        ]
        alerts = detect_multiple_account_failures(events)
        store_analysis(events, alerts, self.path)
        stored_events, stored_alerts = load_dashboard_records(self.path)
        verified, excluded = verified_simulated_alerts(stored_alerts, stored_events)
        self.assertEqual(excluded, 0)
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["rule_id"], "AUTH-002")
        self.assertEqual(verified[0]["distinct_account_count"], 3)
        self.assertEqual(verified[0]["related_event_ids"], [event["event_id"] for event in events])

    def test_invalid_timestamps_are_skipped(self):
        activity, skipped = daily_activity(
            [{"timestamp": "2026-01-15T09:00:00Z"}, {"timestamp": "nonsense"}],
            [{"detection_timestamp": "2026-02-31T00:00:00Z"}],
        )
        self.assertEqual(len(activity), 1)
        self.assertEqual(skipped, 2)

    def test_database_without_identity_or_schema_is_rejected_without_writes(self):
        self.path.write_bytes(b"not sqlite")
        before = self.path.read_bytes()
        with self.assertRaises(FreshDatabaseRequired):
            prepare_dashboard_database(self.path)
        self.assertEqual(self.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
