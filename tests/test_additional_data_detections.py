"""Synthetic-only tests for Priority 2 data detection rules."""

import unittest
from datetime import datetime, timedelta, timezone

from app.additional_data_detections import (
    detect_bulk_read_threshold, detect_cross_account_denied_access,
    detect_unusual_export_volume, detect_role_data_policy_mismatch,
)

BASE = datetime(2026, 10, 3, 9, 0, 0, tzinfo=timezone.utc)


def access(number, seconds, **changes):
    event = {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 1,
        "event_type": "data_access_observed",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "simulated_source_id": "sim_src_01",
        "actor_ref": "SIMUSER-01",
        "actor_role": "student",
        "resource_owner_ref": "SIMUSER-01",
        "data_class": "academic_record",
        "operation": "read",
        "outcome": "allowed",
        "record_count_bucket": 100,
    }
    return {**event, **changes}


def export(number, seconds, **changes):
    event = {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 1,
        "event_type": "data_export_observed",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "simulated_source_id": "sim_src_02",
        "actor_ref": "SIMUSER-02",
        "actor_role": "staff",
        "data_class": "aggregate_report",
        "export_ref": f"SIMEXPORT-{number:04d}",
        "outcome": "allowed",
        "record_count_bucket": 100,
    }
    return {**event, **changes}


def policy():
    return {
        "policy_version": 1,
        "allowed_data_classes_by_role": {
            "student": ["profile", "academic_record", "result_record", "registration_record"],
            "staff": ["profile", "academic_record", "result_record", "registration_record", "aggregate_report"],
            "support": ["profile", "registration_record"],
            "administrator": [
                "profile", "academic_record", "result_record",
                "registration_record", "aggregate_report",
            ],
        },
    }


class PriorityTwoDataDetectionTests(unittest.TestCase):
    def test_data001_sums_allowed_read_buckets_inside_inclusive_window(self):
        events = [access(1, 0, record_count_bucket=100),
                  access(2, 150, record_count_bucket=100),
                  access(3, 300, record_count_bucket=1000)]
        alerts = detect_bulk_read_threshold(events, minimum_bucketed_records=1200)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-001")
        self.assertEqual(alerts[0]["bucketed_record_total"], 1200)
        self.assertEqual(detect_bulk_read_threshold([
            events[0], events[1], access(4, 301, record_count_bucket=1000),
        ], minimum_bucketed_records=1200), [])

    def test_data001_ignores_denied_non_read_and_separate_classes(self):
        events = [
            access(10, 0, outcome="denied", record_count_bucket=10000),
            access(11, 1, operation="write", record_count_bucket=10000),
            access(12, 2, data_class="profile", record_count_bucket=100),
        ]
        self.assertEqual(detect_bulk_read_threshold(events, minimum_bucketed_records=1000), [])

    def test_data002_requires_denied_cross_account_read_attempts(self):
        events = [
            access(20, 0, outcome="denied", resource_owner_ref="SIMUSER-02"),
            access(21, 150, outcome="denied", resource_owner_ref="SIMUSER-03"),
            access(22, 300, outcome="denied", resource_owner_ref="SIMUSER-04"),
        ]
        alerts = detect_cross_account_denied_access(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-002")
        self.assertEqual(alerts[0]["distinct_resource_owner_count"], 3)
        quiet = [
            access(23, 0, outcome="denied", resource_owner_ref="SIMUSER-01"),
            access(24, 1, outcome="allowed", resource_owner_ref="SIMUSER-02"),
        ]
        self.assertEqual(detect_cross_account_denied_access(quiet), [])

    def test_data003_counts_only_allowed_export_bucket_totals(self):
        events = [
            export(30, 0, record_count_bucket=100),
            export(31, 300, record_count_bucket=100),
            export(32, 600, record_count_bucket=1000, outcome="denied"),
        ]
        alerts = detect_unusual_export_volume(events, minimum_bucketed_records=200)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-003")
        self.assertEqual(alerts[0]["bucketed_record_total"], 200)
        self.assertEqual(detect_unusual_export_volume([
            events[0], export(33, 601, record_count_bucket=100),
        ], minimum_bucketed_records=200), [])

    def test_data004_flags_only_allowed_access_outside_supplied_role_policy(self):
        events = [
            access(40, 0, actor_role="student", data_class="aggregate_report", outcome="allowed"),
            access(41, 1, actor_role="student", data_class="aggregate_report", outcome="denied"),
            access(42, 2, actor_role="staff", data_class="aggregate_report", outcome="allowed"),
        ]
        alerts = detect_role_data_policy_mismatch(events, policy())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "DATA-004")
        self.assertEqual(alerts[0]["actor_role"], "student")

    def test_data004_rejects_untrusted_or_malformed_policy_shapes(self):
        bad_policies = (
            {},
            {**policy(), "policy_version": True},
            {**policy(), "extra": 1},
            {**policy(), "allowed_data_classes_by_role": {"student": []}},
            {**policy(), "allowed_data_classes_by_role": {
                **policy()["allowed_data_classes_by_role"], "student": ["unknown"],
            }},
            {**policy(), "allowed_data_classes_by_role": {
                **policy()["allowed_data_classes_by_role"], "student": ["profile", "profile"],
            }},
        )
        for sample in bad_policies:
            with self.subTest(policy=sample), self.assertRaises(ValueError):
                detect_role_data_policy_mismatch([access(50, 0)], sample)

    def test_data_rules_reject_malformed_late_events(self):
        valid = access(60, 0)
        invalid = {**access(61, 1), "simulated": False}
        detectors = (
            lambda batch: detect_bulk_read_threshold(batch),
            lambda batch: detect_cross_account_denied_access(batch),
            lambda batch: detect_unusual_export_volume(batch),
            lambda batch: detect_role_data_policy_mismatch(batch, policy()),
        )
        for detector in detectors:
            with self.subTest(detector=detector), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_bucket_thresholds_reject_booleans_and_zero(self):
        for detector, kw in (
            (detect_bulk_read_threshold, "minimum_bucketed_records"),
            (detect_unusual_export_volume, "minimum_bucketed_records"),
        ):
            with self.subTest(detector=detector.__name__):
                with self.assertRaises(ValueError):
                    detector([access(70, 0)], **{kw: True})
                with self.assertRaises(ValueError):
                    detector([access(71, 0)], **{kw: 0})

    def test_data_results_are_deterministic_for_reversed_input(self):
        events = [access(80, 0, record_count_bucket=1000),
                  access(81, 100, record_count_bucket=100)]
        self.assertEqual(
            detect_bulk_read_threshold(events, minimum_bucketed_records=1000),
            detect_bulk_read_threshold(list(reversed(events)), minimum_bucketed_records=1000),
        )


if __name__ == "__main__":
    unittest.main()
