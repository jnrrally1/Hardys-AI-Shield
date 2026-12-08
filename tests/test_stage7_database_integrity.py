"""Stage 7.6 SQLite integrity evaluation across isolated schema versions."""

import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from app.detection_batches import (
    BATCH_TABLE_DEFINITIONS,
    BATCH_TRIGGER_DEFINITIONS,
    create_fresh_batch_database,
    persist_detection_batch,
    verify_batch_database,
)
from app.evidence_store import (
    TABLES as EVIDENCE_TABLES,
    TRIGGERS as EVIDENCE_TRIGGERS,
    create_fresh_evidence_database,
    persist_detection_evidence_set,
    verify_detection_database if False else verify_evidence_database,
    verify_detection_evidence_set,
)
from app.evidence_verifier import build_detection_evidence
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.performance_workloads import build_workload
from app.storage import (
    EXPECTED_TABLE_DEFINITIONS,
    _canonical_sql,
    create_fresh_dashboard_database,
    verify_dashboard_database,
)

CONFIG = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}


def inspect_sqlite(path: Path) -> dict:
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        triggers = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            )
        }
        definitions = {
            row[0]: row[1] for row in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        return {
            "integrity": connection.execute("PRAGMA integrity_check").fetchall(),
            "foreign_key_violations": connection.execute("PRAGMA foreign_key_check").fetchall(),
            "foreign_keys_enabled": connection.execute("PRAGMA foreign_keys").fetchone()[0],
            "user_version": connection.execute("PRAGMA user_version").fetchone()[0],
            "tables": tables,
            "triggers": triggers,
            "definitions": definitions,
        }
    finally:
        connection.close()


def assert_exact_schema(testcase, inspection, table_definitions, trigger_definitions):
    testcase.assertEqual(inspection["integrity"], [("ok",)])
    testcase.assertEqual(inspection["foreign_key_violations"], [])
    testcase.assertEqual(inspection["foreign_keys_enabled"], 1)
    testcase.assertEqual(inspection["tables"], set(table_definitions))
    testcase.assertEqual(inspection["triggers"], set(trigger_definitions))
    for name, expected in table_definitions.items():
        testcase.assertEqual(
            _canonical_sql(inspection["definitions"][name]),
            _canonical_sql(expected),
            msg=f"Unexpected CREATE TABLE definition: {name}",
        )


class Stage7DatabaseIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ug-ai-shield-stage76-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_schema_v2_integrity_exact_schema_and_metadata(self):
        path = self.root / "dashboard-v2.sqlite"
        database_id = str(uuid.uuid4())
        create_fresh_dashboard_database(path, database_id)
        marker = self.root / "dashboard-v2.marker"
        marker.write_text(
            '{"database_id":"' + database_id + '","schema_version":2}',
            encoding="utf-8",
        )
        verify_dashboard_database(path, marker)
        result = inspect_sqlite(path)
        assert_exact_schema(self, result, EXPECTED_TABLE_DEFINITIONS, {})
        self.assertEqual(result["user_version"], 0)
        connection = sqlite3.connect(path)
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT schema_version FROM dashboard_metadata WHERE singleton=1"
                ).fetchone()[0],
                2,
            )
        finally:
            connection.close()

    def test_schema_v3_integrity_exact_schema_triggers_and_persisted_batch(self):
        path = self.root / "batch-v3.sqlite"
        create_fresh_batch_database(path)
        events = build_workload("sparse", 1)["events"]
        batch_id = str(uuid.uuid4())
        persisted = persist_detection_batch(
            path, batch_id, events, [], created_at="2026-03-01T09:00:00Z"
        )
        self.assertEqual(persisted["state"], "finalized")
        verify_batch_database(path)
        definitions = {**EXPECTED_TABLE_DEFINITIONS, **BATCH_TABLE_DEFINITIONS}
        result = inspect_sqlite(path)
        assert_exact_schema(self, result, definitions, BATCH_TRIGGER_DEFINITIONS)
        self.assertEqual(result["user_version"], 3)
        connection = sqlite3.connect(path)
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT schema_version FROM dashboard_metadata WHERE singleton=1"
                ).fetchone()[0],
                3,
            )
        finally:
            connection.close()

    def test_schema_v4_integrity_exact_schema_triggers_and_persisted_evidence(self):
        batch_path = self.root / "source-v3.sqlite"
        evidence_path = self.root / "evidence-v4.sqlite"
        create_fresh_batch_database(batch_path)
        create_fresh_evidence_database(evidence_path)
        events = build_workload("sparse", 1)["events"]
        batch_id = str(uuid.uuid4())
        persist_detection_batch(
            batch_path, batch_id, events, [], created_at="2026-03-01T09:00:00Z"
        )
        records = build_detection_evidence(
            events, CONFIG, FICTIONAL_LOGIN_BASELINES_V1
        )
        persisted = persist_detection_evidence_set(
            evidence_path, batch_path, batch_id, records,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        verified = verify_detection_evidence_set(
            evidence_path, persisted["evidence_set_id"], batch_path
        )
        self.assertEqual(verified["replay_status"], "matched")
        self.assertEqual(verified["external_batch_comparison"], "matched")
        verify_evidence_database(evidence_path)
        result = inspect_sqlite(evidence_path)
        assert_exact_schema(self, result, EVIDENCE_TABLES, EVIDENCE_TRIGGERS)
        self.assertEqual(result["user_version"], 4)
        connection = sqlite3.connect(evidence_path)
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT schema_version FROM evidence_store_metadata WHERE singleton=1"
                ).fetchone()[0],
                4,
            )
        finally:
            connection.close()

    def test_version_verifiers_reject_cross_version_database_files(self):
        v2 = self.root / "v2.sqlite"
        v3 = self.root / "v3.sqlite"
        v4 = self.root / "v4.sqlite"
        v2_id = str(uuid.uuid4())
        create_fresh_dashboard_database(v2, v2_id)
        marker = self.root / "v2.marker"
        marker.write_text(
            '{"database_id":"' + v2_id + '","schema_version":2}',
            encoding="utf-8",
        )
        create_fresh_batch_database(v3)
        create_fresh_evidence_database(v4)
        with self.assertRaises(Exception):
            verify_batch_database(v2)
        with self.assertRaises(Exception):
            verify_evidence_database(v2)
        with self.assertRaises(Exception):
            verify_dashboard_database(v3, marker)
        with self.assertRaises(Exception):
            verify_evidence_database(v3)
        with self.assertRaises(Exception):
            verify_dashboard_database(v4, marker)
        with self.assertRaises(Exception):
            verify_batch_database(v4)


if __name__ == "__main__":
    unittest.main()
