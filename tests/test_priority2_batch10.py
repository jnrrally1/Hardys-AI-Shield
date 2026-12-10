"""Synthetic tests for Priority 2 batch 10: DATA-008 through DATA-010."""
import unittest
from datetime import datetime, timedelta, timezone
from app.priority2_detections import detect_unusual_data_access_timing, detect_cross_account_data_access, detect_data_access_export_sequences
from app.priority2_evidence_verifier import Priority2EvidenceError, verify_priority2_batch1_alerts
from app.priority2_rule_contract import Priority2ContractError, validate_priority2_alert
BASE = datetime(2026, 9, 10, 9, 0, 0, tzinfo=timezone.utc)

def timing_event(number, seconds=0, **changes):
    return {"event_id": f"SIM-{number:032x}-0001", "event_version": 3,
        "event_type": "data_access_timing_observed", "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, "operation_ref": f"SIMREF-timeop{number:04d}",
        "data_flow_ref": f"SIMREF-timeflow{number:04d}", "operation_type": "read",
        "record_category": "results", "record_count": 20, "owner_username": "fictional_user_01",
        "authorization_decision": "allowed", "sensitivity": "normal",
        "access_time_profile": "within_baseline", "time_baseline_ref": f"SIMREF-baseline{number:03d}", **changes}

def data_event(number, seconds=0, **changes):
    return {"event_id": f"SIM-{number:032x}-0001", "event_version": 3,
        "event_type": "data_access_observed", "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, "operation_ref": f"SIMREF-readop{number:04d}",
        "data_flow_ref": "SIMREF-sharedflow001", "operation_type": "read",
        "record_category": "results", "record_count": 20, "owner_username": "fictional_user_01",
        "authorization_decision": "allowed", "sensitivity": "normal", **changes}

def export_event(number, seconds=0, **changes):
    return {"event_id": f"SIM-{number:032x}-0001", "event_version": 3,
        "event_type": "data_export_observed", "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, "operation_ref": f"SIMREF-exportop{number:04d}",
        "data_flow_ref": "SIMREF-sharedflow001", "export_ref": f"SIMREF-exportref{number:04d}",
        "record_category": "results", "record_count": 20, "owner_username": "fictional_user_01",
        "authorization_decision": "allowed", "export_format": "csv", **changes}

def all_alerts(events):
    return (detect_unusual_data_access_timing(events) + detect_cross_account_data_access(events)
            + detect_data_access_export_sequences(events))

class Priority2BatchTenTests(unittest.TestCase):
    def test_data008_requires_explicit_outside_baseline_allowed_access(self):
        events = [timing_event(1, access_time_profile="outside_baseline"),
            timing_event(2, 1, access_time_profile="within_baseline"),
            timing_event(3, 2, authorization_decision="denied", access_time_profile="outside_baseline"),
            timing_event(4, 3, operation_type="download", access_time_profile="outside_baseline")]
        alerts = detect_unusual_data_access_timing(events)
        self.assertEqual(len(alerts), 2)
        for alert in alerts: validate_priority2_alert("DATA-008", alert)

    def test_data008_rejects_invalid_baseline_reference_and_profile(self):
        for event in (timing_event(10, time_baseline_ref="real-baseline"),
                      timing_event(11, access_time_profile="maybe")):
            with self.assertRaises(ValueError): detect_unusual_data_access_timing([event])

    def test_data009_flags_only_allowed_cross_account_reads(self):
        events = [data_event(20, owner_username="fictional_user_02"),
            data_event(21, 1), data_event(22, 2, owner_username="fictional_user_02", authorization_decision="denied"),
            data_event(23, 3, owner_username="fictional_user_02", operation_type="update")]
        alerts = detect_cross_account_data_access(events)
        self.assertEqual(len(alerts), 1)
        validate_priority2_alert("DATA-009", alerts[0])
        with self.assertRaises(Priority2ContractError):
            validate_priority2_alert("DATA-009", dict(alerts[0], owner_username="fictional_user_01"))

    def test_data010_requires_same_flow_actor_source_owner_and_category(self):
        events = [data_event(30), export_event(31, 600),
            export_event(32, 601, data_flow_ref="SIMREF-otherflow01"),
            export_event(33, 602, username="fictional_user_02"),
            export_event(34, 603, owner_username="fictional_user_02"),
            export_event(35, 604, record_category="finance"),
            export_event(36, 605, authorization_decision="denied")]
        alerts = detect_data_access_export_sequences(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["count"], 2)
        self.assertEqual(alerts[0]["time_window_seconds"], 600)
        validate_priority2_alert("DATA-010", alerts[0])

    def test_data010_excludes_export_before_access_and_outside_window(self):
        self.assertEqual(detect_data_access_export_sequences([export_event(40), data_event(41, 601)]), [])

    def test_independent_replay_verifies_all_three_rules(self):
        events = [timing_event(50, access_time_profile="outside_baseline"),
            data_event(51, 10, owner_username="fictional_user_02"), data_event(52, 20), export_event(53, 620)]
        result = verify_priority2_batch1_alerts(events, all_alerts(events))
        self.assertTrue(result["verified"])
        self.assertEqual(result["verified_alert_count"], 3)
        self.assertEqual({a["rule_id"] for a in result["verified_alerts"]}, {"DATA-008", "DATA-009", "DATA-010"})

    def test_independent_replay_rejects_missing_and_tampered_evidence(self):
        events = [timing_event(60, access_time_profile="outside_baseline")]
        alerts = detect_unusual_data_access_timing(events)
        with self.assertRaises(Priority2EvidenceError): verify_priority2_batch1_alerts(events, [])
        with self.assertRaises(Priority2EvidenceError):
            verify_priority2_batch1_alerts(events, [dict(alerts[0], access_time_profile="within_baseline")])

    def test_invalid_thresholds_and_deterministic_order(self):
        events = [data_event(70), export_event(71, 100)]
        with self.assertRaises(ValueError): detect_data_access_export_sequences(events, time_window_seconds=True)
        self.assertEqual(all_alerts(events), all_alerts(list(reversed(events))))

if __name__ == "__main__": unittest.main()
