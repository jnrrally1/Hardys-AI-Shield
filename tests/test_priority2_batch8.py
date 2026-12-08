"""Synthetic tests for Priority 2 batch 8: DATA-002 through DATA-004."""

import unittest
from datetime import datetime, timedelta, timezone

from app.priority2_detections import (
    detect_bulk_data_extraction,
    detect_sensitive_data_access_anomalies,
    detect_unusual_download_activity,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert

BASE = datetime(2026, 9, 8, 9, 0, 0, tzinfo=timezone.utc)


def data_event(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "data_access_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "operation_ref": f"SIMREF-op{number:06d}",
        "data_flow_ref": f"SIMREF-flow{number:05d}",
        "operation_type": "read",
        "record_category": "results",
        "record_count": 100,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "sensitivity": "normal",
        **changes,
    }


def all_alerts(events):
    return (
        detect_bulk_data_extraction(events)
        + detect_sensitive_data_access_anomalies(events)
        + detect_unusual_download_activity(events)
    )


class Priority2BatchEightTests(unittest.TestCase):
    def test_data002_sums_read_and_download_volume_across_categories(self):
        events = [
            data_event(1, 0, operation_type="read", record_category="profile", record_count=2500),
            data_event(2, 600, operation_type="download", record_category="finance", record_count=2500),
        ]
        alerts = detect_bulk_data_extraction(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-002")
        self.assertEqual(alerts[0]["record_count_total"], 5000)
        self.assertEqual(alerts[0]["count"], 2)
        validate_priority2_alert("DATA-002", alerts[0])

    def test_data002_excludes_denied_operations_and_separates_actor_source(self):
        events = [
            data_event(10, 0, record_count=3000),
            data_event(11, 1, record_count=3000, authorization_decision="denied"),
            data_event(12, 2, record_count=3000, simulated_source_id="sim_src_02"),
        ]
        self.assertEqual(detect_bulk_data_extraction(events), [])

    def test_data003_flags_allowed_sensitive_finance_or_identity_access(self):
        events = [
            data_event(20, 0, record_category="finance", sensitivity="restricted"),
            data_event(21, 1, record_category="identity", sensitivity="sensitive"),
            data_event(22, 2, record_category="results", sensitivity="restricted"),
            data_event(23, 3, record_category="finance", sensitivity="restricted",
                       authorization_decision="denied"),
        ]
        alerts = detect_sensitive_data_access_anomalies(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({a["record_category"] for a in alerts}, {"finance", "identity"})
        for alert in alerts:
            validate_priority2_alert("DATA-003", alert)

    def test_data004_requires_five_allowed_downloads_in_window(self):
        events = [
            data_event(30 + i, seconds, operation_type="download")
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ]
        alerts = detect_unusual_download_activity(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-004")
        self.assertEqual(alerts[0]["count"], 5)
        validate_priority2_alert("DATA-004", alerts[0])
        self.assertEqual(detect_unusual_download_activity(events[:4]), [])

    def test_data004_separates_categories_and_sources(self):
        events = [
            data_event(40 + i, i, operation_type="download")
            for i in range(3)
        ]
        events += [
            data_event(50 + i, i, operation_type="download",
                       record_category="finance")
            for i in range(2)
        ]
        self.assertEqual(detect_unusual_download_activity(events), [])

    def test_independent_replay_verifies_all_three_batch_eight_rules(self):
        events = [
            data_event(60, 0, username="fictional_user_01",
                       simulated_source_id="sim_src_01", operation_type="download",
                       record_category="profile", record_count=2500),
            data_event(61, 600, username="fictional_user_01",
                       simulated_source_id="sim_src_01", operation_type="download",
                       record_category="finance", record_count=2500),
            data_event(62, 1, username="fictional_user_02", owner_username="fictional_user_02",
                       simulated_source_id="sim_src_02", operation_type="read",
                       record_category="identity", sensitivity="sensitive"),
        ]
        events.extend([
            data_event(70 + i, seconds, username="fictional_user_03",
                       simulated_source_id="sim_src_03", operation_type="download",
                       record_category="results", record_count=10)
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ])
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 3)
        self.assertEqual(
            {a["rule_id"] for a in result["verified_alerts"]},
            {"DATA-002", "DATA-003", "DATA-004"},
        )

    def test_independent_replay_rejects_tampered_or_missing_data_evidence(self):
        events = [
            data_event(80, 0, operation_type="read", record_count=2500),
            data_event(81, 10, operation_type="download", record_count=2500),
        ]
        alerts = detect_bulk_data_extraction(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        changed = [dict(alerts[0], record_count_total=4999)]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, changed)

    def test_invalid_thresholds_and_malformed_batches_are_rejected(self):
        valid = data_event(90)
        invalid = dict(data_event(91), event_version=2)
        for detector in (
            detect_bulk_data_extraction,
            detect_sensitive_data_access_anomalies,
            detect_unusual_download_activity,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])
        with self.assertRaises(ValueError):
            detect_bulk_data_extraction([valid], minimum_record_count=True)
        with self.assertRaises(ValueError):
            detect_unusual_download_activity([valid], minimum_downloads=1)

    def test_results_are_deterministic_for_reversed_input(self):
        events = [
            data_event(100 + i, i * 10, operation_type="download")
            for i in range(5)
        ]
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))


if __name__ == "__main__":
    unittest.main()
