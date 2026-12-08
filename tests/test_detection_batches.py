"""Stage 6.4 canonical batch and isolated schema-v3 tests; fictional data only."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app.detection_batches import (
    BATCH_SCHEMA_VERSION,
    BatchDatabasePathOccupied,
    BatchStoreError,
    calculate_batch_digest,
    canonical_batch_bytes,
    create_fresh_batch_database,
    verify_batch_database,
)
from app.storage import initialize_database


BATCH_ID = "00000000-0000-4000-8000-000000000001"


def event(number=1, **changes):
    item = {
        "event_id": f"SIM-{number:032x}-0000",
        "username": "fictional_user_01",
        "event_type": "login_failed",
        "simulated_source_id": "sim_src_01",
        "timestamp": "2026-01-15T09:00:00Z",
        "simulated": True,
    }
    item.update(changes)
    return item


class CanonicalBatchSerializationTests(unittest.TestCase):
    def test_fixed_single_event_test_vector(self):
        expected = (
            b'{"batch_id":"00000000-0000-4000-8000-000000000001",'
            b'"canonicalization_version":"sim-event-batch-json-v1",'
            b'"domain":"ug-ienabler-ai-shield/detection-event-batch",'
            b'"event_count":1,"events":[{"event_id":"SIM-11111111111111111111111111111111-0000",'
            b'"event_type":"login_failed","simulated":true,"simulated_source_id":"sim_src_01",'
            b'"timestamp":"2026-01-15T09:00:00Z","username":"fictional_user_01"}]}'
        )
        actual = canonical_batch_bytes(BATCH_ID, [event(1, event_id="SIM-" + "1" * 32 + "-0000")])
        self.assertEqual(actual, expected)
        self.assertEqual(
            hashlib.sha256(actual).hexdigest(),
            "25fa80a004f0015a2156d26efeaf831e76e9c851d6b2b134db996f5f9a6c6c69",
        )

    def test_repeated_serialization_and_digest_are_stable(self):
        rows = [event(2), event(1, timestamp="2026-01-15T09:00:01Z")]
        self.assertEqual(canonical_batch_bytes(BATCH_ID, rows), canonical_batch_bytes(BATCH_ID, rows))
        self.assertEqual(calculate_batch_digest(BATCH_ID, rows), calculate_batch_digest(BATCH_ID, rows))

    def test_input_order_does_not_change_canonical_bytes_or_digest(self):
        rows = [event(2), event(1)]
        self.assertEqual(canonical_batch_bytes(BATCH_ID, rows), canonical_batch_bytes(BATCH_ID, list(reversed(rows))))
        self.assertEqual(calculate_batch_digest(BATCH_ID, rows), calculate_batch_digest(BATCH_ID, list(reversed(rows))))

    def test_event_content_and_batch_identity_change_digest(self):
        original = [event(1)]
        changed = [event(1, event_type="mfa_failed")]
        self.assertNotEqual(calculate_batch_digest(BATCH_ID, original), calculate_batch_digest(BATCH_ID, changed))
        other_id = "00000000-0000-4000-8000-000000000002"
        self.assertNotEqual(calculate_batch_digest(BATCH_ID, original), calculate_batch_digest(other_id, original))

    def test_empty_batch_has_fixed_valid_representation(self):
        data = canonical_batch_bytes(BATCH_ID, [])
        self.assertIn(b'"event_count":0', data)
        self.assertEqual(calculate_batch_digest(BATCH_ID, []), hashlib.sha256(data).hexdigest())

    def test_duplicate_and_malformed_events_are_rejected(self):
        row = event(1)
        with self.assertRaises(ValueError):
            canonical_batch_bytes(BATCH_ID, [row, dict(row)])
        with self.assertRaises(ValueError):
            canonical_batch_bytes(BATCH_ID, [dict(row, simulated=1)])
        with self.assertRaises(ValueError):
            canonical_batch_bytes(BATCH_ID, [dict(row, unexpected="field")])

    def test_noncanonical_batch_identifiers_are_rejected(self):
        for value in ("not-a-uuid", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                canonical_batch_bytes(value, [])


class IsolatedBatchSchemaV3Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ai-shield-stage64-")
        self.root = Path(self.temp.name)
        self.path = self.root / "batch-test.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_fresh_database_identity_schema_and_version(self):
        created = create_fresh_batch_database(self.path)
        self.assertEqual(created, self.path)
        verify_batch_database(self.path)
        con = sqlite3.connect(self.path)
        try:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], BATCH_SCHEMA_VERSION)
            self.assertEqual(
                con.execute("SELECT schema_version FROM dashboard_metadata WHERE singleton=1").fetchone()[0],
                BATCH_SCHEMA_VERSION,
            )
            tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({
                "security_events", "alerts", "alert_events", "dashboard_metadata",
                "detection_batches", "detection_batch_events", "detection_batch_alerts",
            }.issubset(tables))
        finally:
            con.close()

    def test_existing_database_path_is_never_opened_or_overwritten(self):
        self.path.write_bytes(b"pre-existing fictional test artifact")
        before = self.path.read_bytes()
        with self.assertRaises(BatchDatabasePathOccupied):
            create_fresh_batch_database(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_marker_or_sidecar_collision_fails_safely(self):
        marker = self.path.with_name(f".{self.path.name}.batch-store-created")
        marker.write_text("do not overwrite", encoding="utf-8")
        with self.assertRaises(BatchDatabasePathOccupied):
            create_fresh_batch_database(self.path)
        self.assertEqual(marker.read_text(encoding="utf-8"), "do not overwrite")
        marker.unlink()
        Path(f"{self.path}-wal").write_bytes(b"sidecar")
        with self.assertRaises(BatchDatabasePathOccupied):
            create_fresh_batch_database(self.path)
        self.assertTrue(Path(f"{self.path}-wal").exists())

    def test_schema_v2_database_is_not_accepted_as_batch_schema_v3(self):
        legacy = self.root / "legacy-v2.sqlite3"
        initialize_database(legacy)
        before = hashlib.sha256(legacy.read_bytes()).hexdigest()
        with self.assertRaises(BatchStoreError):
            verify_batch_database(legacy)
        self.assertEqual(hashlib.sha256(legacy.read_bytes()).hexdigest(), before)

    def test_finalized_batch_and_membership_are_immutable(self):
        create_fresh_batch_database(self.path)
        con = sqlite3.connect(self.path)
        con.execute("PRAGMA foreign_keys = ON")
        try:
            con.execute(
                "INSERT INTO security_events VALUES (?, ?, ?, ?, ?, 1)",
                (event(1)["event_id"], "fictional_user_01", "login_failed", "sim_src_01", "2026-01-15T09:00:00Z"),
            )
            digest = calculate_batch_digest(BATCH_ID, [event(1)])
            con.execute(
                """INSERT INTO detection_batches
                (batch_id,batch_contract_version,canonicalization_version,created_at,event_count,
                 alert_count,event_digest_algorithm,event_digest,simulated_only,state)
                VALUES (?,1,'sim-event-batch-json-v1','2026-01-15T09:00:00Z',1,0,'sha256',?,1,'writing')""",
                (BATCH_ID, digest),
            )
            con.execute(
                "INSERT INTO detection_batch_events(batch_id,event_id,ordinal) VALUES (?,?,0)",
                (BATCH_ID, event(1)["event_id"]),
            )
            con.execute("UPDATE detection_batches SET state='finalized' WHERE batch_id=?", (BATCH_ID,))
            con.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("UPDATE detection_batches SET event_count=2 WHERE batch_id=?", (BATCH_ID,))
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("DELETE FROM detection_batches WHERE batch_id=?", (BATCH_ID,))
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("DELETE FROM detection_batch_events WHERE batch_id=?", (BATCH_ID,))
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute(
                    "INSERT INTO detection_batch_events(batch_id,event_id,ordinal) VALUES (?,?,1)",
                    (BATCH_ID, event(1)["event_id"]),
                )
        finally:
            con.close()

    def test_finalize_rejects_incorrect_membership_count(self):
        create_fresh_batch_database(self.path)
        con = sqlite3.connect(self.path)
        try:
            con.execute(
                """INSERT INTO detection_batches
                (batch_id,batch_contract_version,canonicalization_version,created_at,event_count,
                 alert_count,event_digest_algorithm,event_digest,simulated_only,state)
                VALUES (?,1,'sim-event-batch-json-v1','2026-01-15T09:00:00Z',1,0,'sha256',?,1,'writing')""",
                (BATCH_ID, "0" * 64),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("UPDATE detection_batches SET state='finalized' WHERE batch_id=?", (BATCH_ID,))
        finally:
            con.close()


if __name__ == "__main__":
    unittest.main()
