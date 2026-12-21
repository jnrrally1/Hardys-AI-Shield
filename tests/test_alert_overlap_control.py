"""Synthetic tests for deterministic alert overlap and duplicate control."""
import unittest
from datetime import datetime, timedelta, timezone
from app.alert_overlap_control import AlertOverlapError, aggregate_overlapping_alerts


def envelope(rule_id, event_ids, second, contract="v3"):
    return {"contract_version": contract, "alert": {
        "rule_id": rule_id, "related_event_ids": event_ids,
        "detection_timestamp": f"2026-01-01T00:00:{second:02d}+00:00",
        "message": "synthetic advisory fixture",
    }}


class AlertOverlapControlTests(unittest.TestCase):
    def test_multiple_rules_on_same_event_group_without_dropping_alerts(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-0001"], 1),
            envelope("WEB-002", ["SIM-EVENT-0001"], 2),
            envelope("WEB-003", ["SIM-EVENT-0001"], 3)])
        self.assertEqual(result["incident_count"], 1)
        incident = result["incidents"][0]
        self.assertEqual(incident["alert_count"], 3)
        self.assertEqual(incident["rule_ids"], ["WEB-001", "WEB-002", "WEB-003"])
        self.assertEqual(len(incident["alerts"]), 3)

    def test_exact_repeats_are_counted_once_but_retained(self):
        repeated = envelope("API-010", ["SIM-EVENT-0002"], 4)
        result = aggregate_overlapping_alerts([repeated, repeated])
        self.assertEqual(result["unique_alert_count"], 1)
        self.assertEqual(result["duplicate_observations_suppressed"], 1)
        self.assertEqual(result["incidents"][0]["alerts"][0]["duplicate_count"], 1)

    def test_distinct_event_references_remain_independent(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-0003"], 5),
            envelope("WEB-001", ["SIM-EVENT-0004"], 5)])
        self.assertEqual(result["incident_count"], 2)

    def test_transitive_overlap_groups_chain(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-0005"], 1),
            envelope("API-003", ["SIM-EVENT-0005", "SIM-EVENT-0006"], 2),
            envelope("DATA-003", ["SIM-EVENT-0006"], 3)])
        self.assertEqual(result["incident_count"], 1)
        self.assertEqual(result["incidents"][0]["alert_count"], 3)

    def test_total_incident_span_is_bounded_across_transitive_links(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-SPAN"], 1),
            envelope("WEB-002", ["SIM-EVENT-SPAN"], 4),
            envelope("WEB-003", ["SIM-EVENT-SPAN"], 7),
        ], correlation_window_seconds=5)
        self.assertEqual(result["incident_count"], 2)
        spans = [
            (item["last_seen"], item["first_seen"])
            for item in result["incidents"]
        ]
        for last_seen, first_seen in spans:
            from datetime import datetime
            end = datetime.fromisoformat(last_seen)
            start = datetime.fromisoformat(first_seen)
            self.assertLessEqual((end - start).total_seconds(), 5)

    def test_total_incident_span_accepts_exact_window_boundary(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-BOUND"], 1),
            envelope("WEB-002", ["SIM-EVENT-BOUND"], 3),
            envelope("WEB-003", ["SIM-EVENT-BOUND"], 6),
        ], correlation_window_seconds=5)
        self.assertEqual(result["incident_count"], 1)
        self.assertEqual(result["incidents"][0]["first_seen"], "2026-01-01T00:00:01+00:00")
        self.assertEqual(result["incidents"][0]["last_seen"], "2026-01-01T00:00:06+00:00")

    def test_same_event_id_can_link_alerts_within_one_contract(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-INTRA"], 1, "v3"),
            envelope("WEB-002", ["SIM-EVENT-INTRA"], 2, "v3"),
        ])
        self.assertEqual(result["incident_count"], 1)

    def test_rejects_event_id_collision_across_contracts(self):
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([
                envelope("AUTH-004", ["SIM-EVENT-0007"], 10, "v1"),
                envelope("WEB-001", ["SIM-EVENT-0007"], 11, "v3"),
            ])

    def test_outside_window_keeps_shared_event_reference_in_separate_incidents(self):
        shared_event_id = "SIM-EVENT-0008"
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", [shared_event_id], 1),
            envelope("WEB-002", [shared_event_id], 20)], correlation_window_seconds=5)
        self.assertEqual(result["incident_count"], 2)
        self.assertEqual(
            [incident["related_event_ids"] for incident in result["incidents"]],
            [[shared_event_id], [shared_event_id]],
        )

    def test_input_order_does_not_change_incidents(self):
        cases = [envelope("WEB-001", ["SIM-EVENT-0009"], 1),
                 envelope("WEB-002", ["SIM-EVENT-0009"], 2),
                 envelope("API-003", ["SIM-EVENT-0010"], 3)]
        self.assertEqual(aggregate_overlapping_alerts(cases),
                         aggregate_overlapping_alerts(list(reversed(cases))))

    def test_same_identity_with_different_payload_is_not_suppressed(self):
        first = envelope("WEB-001", ["SIM-EVENT-0017"], 1)
        second = envelope("WEB-001", ["SIM-EVENT-0017"], 1)
        second["alert"]["message"] = "different synthetic finding detail"
        result = aggregate_overlapping_alerts([first, second])
        self.assertEqual(result["unique_alert_count"], 2)
        self.assertEqual(result["incidents"][0]["alert_count"], 2)

    def test_same_rule_and_event_but_different_timestamp_is_not_exact_duplicate(self):
        result = aggregate_overlapping_alerts([
            envelope("WEB-001", ["SIM-EVENT-0011"], 1),
            envelope("WEB-001", ["SIM-EVENT-0011"], 2)])
        self.assertEqual(result["unique_alert_count"], 2)
        self.assertEqual(result["incidents"][0]["alert_count"], 2)

    def test_rejects_invalid_contracts_and_timestamps(self):
        bad = envelope("WEB-001", ["SIM-EVENT-0012"], 1)
        bad["contract_version"] = "v5"
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([bad])
        bad = envelope("WEB-001", ["SIM-EVENT-0013"], 1)
        bad["alert"]["detection_timestamp"] = "2026-01-01T00:00:01"
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([bad])

    def test_rejects_invalid_window_and_duplicate_event_ids(self):
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([envelope("WEB-001", ["SIM-EVENT-0014"], 1)],
                                         correlation_window_seconds=True)
        bad = envelope("WEB-001", ["SIM-EVENT-0015", "SIM-EVENT-0015"], 1)
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([bad])

    def test_accepts_existing_lowercase_hex_synthetic_event_ids(self):
        result = aggregate_overlapping_alerts([
            envelope("AUTH-004", ["SIM-" + "a" * 32 + "-0001"], 1, "v1")
        ])
        self.assertEqual(result["incident_count"], 1)

    def test_rejects_non_string_contract_version_cleanly(self):
        bad = envelope("WEB-001", ["SIM-EVENT-0016"], 1)
        bad["contract_version"] = []
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([bad])

    def test_rejects_empty_and_malformed_inputs(self):
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([])
        with self.assertRaises(AlertOverlapError):
            aggregate_overlapping_alerts([{"contract_version": "v3", "alert": {}}])



    def test_pair_processing_preserves_component_merge_order(self):
        # A rejected merge must not be retried after the same pair is reached
        # through another event ID. This guards the bounded-span semantics.
        refs = ["SIM-EVENT-0000", "SIM-EVENT-0001", "SIM-EVENT-0002", "SIM-EVENT-0003"]
        cases = [
            envelope("WEB-001", [refs[0], refs[1], refs[3]], 1),
            envelope("WEB-002", [refs[2]], 5),
            envelope("WEB-003", [refs[2], refs[3]], 7),
            envelope("WEB-004", [refs[0], refs[1], refs[2]], 9),
            envelope("WEB-005", [refs[2], refs[3]], 12),
        ]
        result = aggregate_overlapping_alerts(cases, correlation_window_seconds=5)
        memberships = [
            [alert["alert"]["detection_timestamp"] for alert in incident["alerts"]]
            for incident in result["incidents"]
        ]
        self.assertEqual(
            memberships,
            [
                ["2026-01-01T00:00:01+00:00"],
                ["2026-01-01T00:00:05+00:00", "2026-01-01T00:00:09+00:00"],
                ["2026-01-01T00:00:07+00:00", "2026-01-01T00:00:12+00:00"],
            ],
        )


    def test_maximum_fanout_stress_case_uses_bounded_grouping(self):
        # Exercise the configured maxima together: 1,000 unique alerts, each
        # referencing the same 500 synthetic events. Pairwise comparison for
        # every event would repeat hundreds of millions of comparisons.
        event_ids = [f"SIM-FANOUT-{index:04d}" for index in range(500)]
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        alerts = [
            {
                "contract_version": "v3",
                "alert": {
                    "rule_id": "WEB-001",
                    "related_event_ids": event_ids,
                    "detection_timestamp": (start + timedelta(seconds=index)).isoformat(),
                    "message": "synthetic maximum-fanout fixture",
                },
            }
            for index in range(1_000)
        ]
        result = aggregate_overlapping_alerts(alerts, correlation_window_seconds=3_600)
        self.assertEqual(result["input_alert_count"], 1_000)
        self.assertEqual(result["unique_alert_count"], 1_000)
        self.assertEqual(result["incident_count"], 1)
        self.assertEqual(result["incidents"][0]["alert_count"], 1_000)

if __name__ == "__main__":
    unittest.main()
