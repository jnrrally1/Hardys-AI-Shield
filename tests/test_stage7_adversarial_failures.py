"""Stage 7.4 adversarial persistence tests using isolated synthetic stores."""

import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import app.evidence_store as evidence_store
from app.detection_batches import create_fresh_batch_database, persist_detection_batch
from app.evidence_store import EvidenceStoreError, create_fresh_evidence_database, persist_detection_evidence_set
from app.log_parser import normalize_events
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1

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

        with sqlite3.connect(self.evidence_db) as connection:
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


if __name__ == "__main__":
    unittest.main()
