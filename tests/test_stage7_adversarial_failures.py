"""Stage 7.4 adversarial persistence tests using isolated synthetic stores."""

import hashlib
from contextlib import closing
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import app.evidence_store as evidence_store
import app.detection_batches as detection_batches
from app.detection_batches import (
    BatchStoreError,
    create_fresh_batch_database,
    inspect_legacy_batch_history,
    persist_detection_batch,
    verify_batch_database,
)
from app.evidence_store import (
    EvidenceStoreError,
    create_fresh_evidence_database,
    persist_detection_evidence_set,
    verify_evidence_database,
)
from app.log_parser import normalize_events
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.storage import create_fresh_dashboard_database

CONFIGURATION = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}


class Stage74AdversarialFailureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.batch_db = self.root / "batches-v3.sqlite"
        self.evidence_db = self.root / "evidence-v4.sqlite"
        create_fresh_batch_database(self.batch_db)
        create_fresh_evidence_database(self.evidence_db)
        self.events = normalize_events([{
            "event_id": "SIM-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-0000",
            "username": "fictional_user_01",
            "event_type": "login_success",
            "simulated_source_id": "sim_src_01",
            "timestamp": "2026-01-15T09:00:00Z",
            "simulated": True,
        }])
        self.batch_id = str(uuid.uuid4())
        persist_detection_batch(self.batch_db, self.batch_id, self.events, [])

    def tearDown(self):
        self.temp.cleanup()

    def test_injected_finalization_failure_rolls_back_all_evidence_rows(self):
        original_connect = evidence_store._connect

        def connect_with_failure_trigger(path):
            connection = original_connect(path)
            connection.execute("""
                CREATE TEMP TRIGGER inject_evidence_finalize_failure
                BEFORE UPDATE OF state ON detection_evidence_sets
                WHEN NEW.state = 'finalized'
                BEGIN
                    SELECT RAISE(ABORT, 'injected test failure');
                END
            """)
            return connection

        with patch("app.evidence_store._connect", side_effect=connect_with_failure_trigger):
            with self.assertRaises(EvidenceStoreError):
                persist_detection_evidence_set(
                    self.evidence_db, self.batch_db, self.batch_id, [],
                    CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
                )

        with closing(sqlite3.connect(self.evidence_db)) as connection, connection:
            for table in (
                "evidence_config_snapshots",
                "evidence_baseline_snapshots",
                "detection_evidence_sets",
            ):
                count = connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                self.assertEqual(count, 0, table)

        from app.detection_batches import get_detection_batch
        restored = get_detection_batch(self.batch_db, self.batch_id)
        self.assertEqual(restored["event_count"], 1)
        self.assertEqual(restored["alert_count"], 0)

    def _persist_zero_alert_evidence(self):
        result = persist_detection_evidence_set(
            self.evidence_db, self.batch_db, self.batch_id, [],
            CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        )
        return result["evidence_set_id"]

    def test_failure_classification_missing_set_is_unverifiable(self):
        result = evidence_store.verify_detection_evidence_set(
            self.evidence_db, "evidence-v2:" + "0" * 64
        )
        self.assertEqual(result["status"], "unverifiable")
        self.assertEqual(result["reason_codes"], ["EVIDENCE_SET_NOT_FOUND"])

    def test_failure_classification_missing_external_store_is_unavailable_not_invalid(self):
        evidence_set_id = self._persist_zero_alert_evidence()
        missing_source = self.root / "source-store-not-present.sqlite"
        result = evidence_store.verify_detection_evidence_set(
            self.evidence_db, evidence_set_id, missing_source
        )
        self.assertEqual(result["status"], "verified_replay_internal_digests_only")
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["external_batch_comparison"], "unavailable")

    def test_unexpected_external_comparison_error_is_not_swallowed(self):
        evidence_set_id = self._persist_zero_alert_evidence()
        with patch(
            "app.evidence_store.get_detection_batch",
            side_effect=RuntimeError("injected unexpected programming failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "injected unexpected"):
                evidence_store.verify_detection_evidence_set(
                    self.evidence_db, evidence_set_id, self.batch_db
                )

    def test_failure_classification_malformed_persisted_json_is_invalid(self):
        evidence_set_id = self._persist_zero_alert_evidence()
        with closing(sqlite3.connect(self.evidence_db)) as connection, connection:
            # Simulate privileged file-level tampering: ordinary SQL updates are
            # correctly blocked by the immutability triggers, so remove those
            # guards only inside this disposable adversarial-test database.
            connection.execute("DROP TRIGGER evidence_sets_no_update_finalized")
            connection.execute("DROP TRIGGER evidence_sets_finalize_once")
            connection.execute(
                "UPDATE detection_evidence_sets SET envelope_json=? WHERE evidence_set_id=?",
                ("{", evidence_set_id),
            )
        result = evidence_store.verify_detection_evidence_set(
            self.evidence_db, evidence_set_id
        )
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(
            result["reason_codes"], ["EVIDENCE_STORE_OR_CONTENT_INVALID"]
        )

    def test_injected_membership_failure_rolls_back_schema_v3_batch(self):
        database = self.root / "batch-rollback-v3.sqlite"
        create_fresh_batch_database(database)
        batch_id = str(uuid.uuid4())
        original_connection = detection_batches._batch_connection

        def connect_with_failure_trigger(path, *, read_only=False):
            connection = original_connection(path, read_only=read_only)
            if not read_only:
                connection.execute("""
                    CREATE TEMP TRIGGER inject_batch_membership_failure
                    BEFORE INSERT ON detection_batch_events
                    BEGIN
                        SELECT RAISE(ABORT, 'injected test failure');
                    END
                """)
            return connection

        with patch(
            "app.detection_batches._batch_connection",
            side_effect=connect_with_failure_trigger,
        ):
            with self.assertRaises(BatchStoreError):
                persist_detection_batch(
                    database, batch_id, self.events, [],
                    created_at="2026-01-15T09:01:00Z",
                )

        with closing(sqlite3.connect(database)) as connection, connection:
            for table in (
                "detection_batches",
                "security_events",
                "detection_batch_events",
                "alerts",
                "alert_events",
                "detection_batch_alerts",
            ):
                count = connection.execute(
                    f"SELECT count(*) FROM {table}"
                ).fetchone()[0]
                self.assertEqual(count, 0, table)

        # The failed transaction leaves the fresh store usable.
        recovered = persist_detection_batch(
            database, str(uuid.uuid4()), [], [],
            created_at="2026-01-15T09:02:00Z",
        )
        self.assertEqual(recovered["state"], "finalized")
        self.assertEqual(recovered["event_count"], 0)

    def test_schema_v2_v3_v4_stores_remain_isolated_and_unmodified(self):
        dashboard_v2 = self.root / "dashboard-v2.sqlite"
        batch_v3 = self.root / "batch-v3.sqlite"
        evidence_v4 = self.root / "evidence-v4-isolation.sqlite"

        create_fresh_dashboard_database(dashboard_v2, str(uuid.uuid4()))
        create_fresh_batch_database(batch_v3)
        create_fresh_evidence_database(evidence_v4)

        def digest(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        before = {path: digest(path) for path in (dashboard_v2, batch_v3, evidence_v4)}

        with closing(sqlite3.connect(dashboard_v2)) as connection, connection:
            version = connection.execute(
                "SELECT schema_version FROM dashboard_metadata WHERE singleton=1"
            ).fetchone()[0]
            self.assertEqual(version, 2)
        with closing(sqlite3.connect(batch_v3)) as connection, connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 3)
        with closing(sqlite3.connect(evidence_v4)) as connection, connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)

        legacy = inspect_legacy_batch_history(dashboard_v2)
        self.assertEqual(legacy["schema_version"], 2)
        self.assertEqual(legacy["batch_membership"], "unknown_unverifiable")
        self.assertFalse(legacy["migration_performed"])

        verify_batch_database(batch_v3)
        verify_evidence_database(evidence_v4)

        with self.assertRaises(BatchStoreError):
            verify_batch_database(dashboard_v2)
        with self.assertRaises(BatchStoreError):
            verify_batch_database(evidence_v4)
        with self.assertRaises(EvidenceStoreError):
            verify_evidence_database(dashboard_v2)
        with self.assertRaises(EvidenceStoreError):
            verify_evidence_database(batch_v3)

        after = {path: digest(path) for path in (dashboard_v2, batch_v3, evidence_v4)}
        self.assertEqual(after, before, "cross-version verification must not mutate stores")


if __name__ == "__main__":
    unittest.main()
