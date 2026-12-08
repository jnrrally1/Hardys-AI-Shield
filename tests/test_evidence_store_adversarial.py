"""Adversarial and determinism tests for the isolated evidence store."""
import copy
import json
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from app.detection_batches import calculate_batch_digest, create_fresh_batch_database, persist_detection_batch
from app.evidence_store import (
    MAX_ENVELOPE_BYTES,
    TRIGGERS,
    _unique_pairs,
    create_fresh_evidence_database,
    list_detection_evidence_sets,
    persist_detection_evidence_set,
    verify_detection_evidence_set,
)
from app.evidence_verifier import build_detection_evidence
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from test_evidence_store import CONFIG, make_events


class EvidenceStoreAdversarialTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.batch_path = root / "batches.sqlite"
        self.evidence_path = root / "evidence.sqlite"
        self.events = make_events()
        self.batch_id = "00000000-0000-4000-8000-000000000001"
        create_fresh_batch_database(self.batch_path)
        create_fresh_evidence_database(self.evidence_path)
        persist_detection_batch(self.batch_path, self.batch_id, self.events, [])
        self.records = build_detection_evidence(self.events, CONFIG, FICTIONAL_LOGIN_BASELINES_V1)
        result = persist_detection_evidence_set(
            self.evidence_path, self.batch_path, self.batch_id, self.records,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        self.evidence_set_id = result["evidence_set_id"]

    def tearDown(self):
        self.temp.cleanup()

    def _privileged_update(self, table, column, value, where_column, where_value, trigger_name):
        connection = sqlite3.connect(self.evidence_path)
        try:
            connection.execute("DROP TRIGGER " + trigger_name)
            connection.execute(
                "UPDATE " + table + " SET " + column + "=? WHERE " + where_column + "=?",
                (value, where_value),
            )
            connection.execute(TRIGGERS[trigger_name])
            connection.commit()
        finally:
            connection.close()

    def test_batch_digest_golden_vector(self):
        event = [{
            "event_id": "SIM-00000000000000000000000000000001-0000",
            "username": "fictional_user_01",
            "event_type": "login_failed",
            "simulated_source_id": "sim_src_01",
            "timestamp": "2026-01-15T09:00:00Z",
            "simulated": True,
        }]
        self.assertEqual(
            calculate_batch_digest(self.batch_id, event),
            "5c80fa63bf1467de43963996fa58b904a2fba25a0f0487c44638a0d4689eb5b9",
        )

    def test_evidence_digest_is_stable_when_input_record_order_changes(self):
        first = persist_detection_evidence_set(
            self.evidence_path, self.batch_path, self.batch_id, self.records,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        reversed_records = list(reversed(self.records))
        second = persist_detection_evidence_set(
            self.evidence_path, self.batch_path, self.batch_id, reversed_records,
            CONFIG, FICTIONAL_LOGIN_BASELINES_V1,
        )
        self.assertEqual(first["evidence_set_id"], second["evidence_set_id"])

    def test_privileged_display_text_tampering_is_detected_by_envelope_digest(self):
        connection = sqlite3.connect(self.evidence_path)
        row = connection.execute(
            "SELECT envelope_json FROM detection_evidence_sets WHERE evidence_set_id=?",
            (self.evidence_set_id,),
        ).fetchone()
        connection.close()
        envelope = json.loads(row[0])
        envelope["evidence_records"][0]["display_message"] += " tampered"
        serialized = json.dumps(envelope, ensure_ascii=False, allow_nan=False,
                                sort_keys=True, separators=(",", ":"))
        self._privileged_update(
            "detection_evidence_sets", "envelope_json", serialized,
            "evidence_set_id", self.evidence_set_id, "evidence_sets_no_update_finalized",
        )
        result = verify_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        self.assertEqual(result["status"], "invalid")

    def test_configuration_snapshot_tampering_is_detected(self):
        connection = sqlite3.connect(self.evidence_path)
        row = connection.execute(
            "SELECT config_snapshot_id FROM detection_evidence_sets WHERE evidence_set_id=?",
            (self.evidence_set_id,),
        ).fetchone()
        connection.close()
        self._privileged_update(
            "evidence_config_snapshots", "canonical_json", "{}",
            "snapshot_id", row[0], "config_snapshots_no_update",
        )
        result = verify_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        self.assertEqual(result["status"], "invalid")

    def test_oversized_envelope_fails_before_json_processing(self):
        oversized = " " * (MAX_ENVELOPE_BYTES + 1)
        self._privileged_update(
            "detection_evidence_sets", "envelope_json", oversized,
            "evidence_set_id", self.evidence_set_id, "evidence_sets_no_update_finalized",
        )
        result = verify_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        self.assertEqual(result["status"], "invalid")

    def test_deeply_nested_envelope_is_rejected_before_json_parsing(self):
        nested = "[" * 65 + "0" + "]" * 65
        self._privileged_update(
            "detection_evidence_sets", "envelope_json", nested,
            "evidence_set_id", self.evidence_set_id, "evidence_sets_no_update_finalized",
        )
        result = verify_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["reason_codes"], ["EVIDENCE_STORE_OR_CONTENT_INVALID"])

    def test_marker_identity_tampering_fails_closed(self):
        marker = self.evidence_path.with_name("." + self.evidence_path.name + ".evidence-store-created")
        marker.write_text('{"store_id":"00000000-0000-4000-8000-000000000002","schema_version":4,"store":"persistent-detection-evidence"}', encoding="utf-8")
        result = verify_detection_evidence_set(self.evidence_path, self.evidence_set_id)
        self.assertEqual(result["status"], "invalid")

    def test_different_external_batch_with_same_batch_id_is_mismatch(self):
        other_path = Path(self.temp.name) / "other-batches.sqlite"
        create_fresh_batch_database(other_path)
        changed = copy.deepcopy(self.events)
        changed[0]["username"] = "fictional_user_05"
        persist_detection_batch(other_path, self.batch_id, changed, [])
        result = verify_detection_evidence_set(
            self.evidence_path, self.evidence_set_id, other_path
        )
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["external_batch_comparison"], "mismatch")

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            _unique_pairs([("version", 1), ("version", 2)])

    def test_listing_limits_reject_boolean_and_oversized_values(self):
        with self.assertRaises(ValueError):
            list_detection_evidence_sets(self.evidence_path, limit=True)
        with self.assertRaises(ValueError):
            list_detection_evidence_sets(self.evidence_path, limit=501)


if __name__ == "__main__":
    unittest.main()
