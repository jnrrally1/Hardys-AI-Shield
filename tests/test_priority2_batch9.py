"""Synthetic tests for Priority 2 batch 9: DATA-005 through DATA-007."""

import unittest
from datetime import datetime, timedelta, timezone

from app.priority2_detections import (
    detect_repeated_export_activity,
    detect_unauthorized_data_modification_attempts,
    detect_data_deletion_anomalies,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import validate_priority2_alert

BASE = datetime(2026, 9, 9, 9, 0, 0, tzinfo=timezone.utc)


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
        "record_count": 10,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "sensitivity": "normal",
        **changes,
    }


def export_event(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "data_export_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "operation_ref": f"SIMREF-expop{number:04d}",
        "data_flow_ref": f"SIMREF-expflow{number:04d}",
        "export_ref": f"SIMREF-export{number:04d}",
        "record_category": "results",
        "record_count": 100,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "export_format": "csv",
        **changes,
    }


def all_alerts(events):
    return (
        detect_repeated_export_activity(events)
        + detect_unauthorized_data_modification_attempts(events)
        + detect_data_deletion_anomalies(events)
    )


class Priority2BatchNineTests(unittest.TestCase):
    def test_data005_requires_three_allowed_exports_in_inclusive_window(self):
        events = [export_event(1 + i, seconds) for i, seconds in enumerate((0, 300, 600))]
        alerts = detect_repeated_export_activity(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-005")
        self.assertEqual(alerts[0]["count"], 3)
        validate_priority2_alert("DATA-005", alerts[0])
        self.assertEqual(detect_repeated_export_activity(events[:2]), [])

    def test_data005_excludes_denied_exports_and_separates_sources(self):
        events = [
            export_event(10, 0, authorization_decision="denied"),
            export_event(11, 1, simulated_source_id="sim_src_02"),
            export_event(12, 2, simulated_source_id="sim_src_02"),
            export_event(13, 3, simulated_source_id="sim_src_03"),
        ]
        self.assertEqual(detect_repeated_export_activity(events), [])

    def test_data006_flags_denied_updates_not_successful_changes(self):
        events = [
            data_event(20, 0, operation_type="update", authorization_decision="denied"),
            data_event(21, 1, operation_type="update", authorization_decision="allowed"),
            data_event(22, 2, operation_type="read", authorization_decision="denied"),
        ]
        alerts = detect_unauthorized_data_modification_attempts(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-006")
        self.assertEqual(alerts[0]["authorization_decision"], "denied")
        validate_priority2_alert("DATA-006", alerts[0])

    def test_data007_requires_five_allowed_deletions_and_separates_categories(self):
        events = [
            data_event(30 + i, seconds, operation_type="delete")
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ]
        alerts = detect_data_deletion_anomalies(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-007")
        self.assertEqual(alerts[0]["count"], 5)
        validate_priority2_alert("DATA-007", alerts[0])
        mixed = events[:3] + [
            data_event(40, 1, operation_type="delete", record_category="finance"),
            data_event(41, 2, operation_type="delete", record_category="finance"),
        ]
        self.assertEqual(detect_data_deletion_anomalies(mixed), [])

    def test_independent_replay_verifies_all_three_batch_nine_rules(self):
        events = [export_event(50 + i, seconds) for i, seconds in enumerate((0, 300, 600))]
        events.append(data_event(60, 601, operation_type="update", authorization_decision="denied"))
        events.extend([
            data_event(70 + i, seconds, operation_type="delete")
            for i, seconds in enumerate((0, 75, 150, 225, 300))
        ])
        alerts = all_alerts(events)
        result = verify_priority2_batch1_alerts(events, alerts)
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 3)
        self.assertEqual(
            {alert["rule_id"] for alert in result["verified_alerts"]},
            {"DATA-005", "DATA-006", "DATA-007"},
        )

    def test_independent_replay_rejects_missing_and_tampered_evidence(self):
        events = [export_event(80 + i, i * 10) for i in range(3)]
        alerts = detect_repeated_export_activity(events)
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [])
        tampered = [dict(alerts[0], minimum_count=2)]
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, tampered)

    def test_invalid_thresholds_and_malformed_batches_are_rejected(self):
        valid = export_event(90)
        invalid = dict(export_event(91), simulated=False)
        for detector in (
            detect_repeated_export_activity,
            detect_unauthorized_data_modification_attempts,
            detect_data_deletion_anomalies,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])
        with self.assertRaises(ValueError):
            detect_repeated_export_activity([valid], minimum_exports=True)
        with self.assertRaises(ValueError):
            detect_data_deletion_anomalies([data_event(92)], minimum_deletions=1)

    def test_deterministic_for_reversed_input(self):
        events = [data_event(100 + i, i * 10, operation_type="delete") for i in range(5)]
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))


if __name__ == "__main__":
    unittest.main()
