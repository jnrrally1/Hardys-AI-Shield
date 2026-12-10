"""Synthetic boundary and malformed-input tests for AVAIL-001..005."""
import unittest
from datetime import datetime, timedelta, timezone

from app.priority3_detections import (
    detect_elevated_service_latency, detect_error_rate_spike, detect_queue_backlog_growth,
    detect_capacity_saturation, detect_dependency_availability_cascade,
    detect_priority3_availability_rules,
)

BASE = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)


def event(n, kind, seconds, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001", "event_version": 4,
        "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, **fields,
    }


class PriorityThreeAvailabilityTests(unittest.TestCase):
    def test_avail001_requires_five_above_threshold_observations(self):
        events = [
            event(i, "service_latency_observed", seconds,
                  service_ref="SIMSERVICE-service01", latency_ms=2001)
            for i, seconds in enumerate((0, 60, 120, 180, 300), 100)
        ]
        alerts = detect_elevated_service_latency(events)
        self.assertEqual([a["rule_id"] for a in alerts], ["AVAIL-001"])
        self.assertEqual(alerts[0]["count"], 5)
        self.assertEqual(detect_elevated_service_latency(events[:4]), [])

    def test_avail002_uses_minimum_request_count_and_inclusive_ratio(self):
        positive = event(110, "request_outcome_observed", 0,
                         service_ref="SIMSERVICE-service01",
                         total_requests=100, failed_requests=20)
        self.assertEqual([a["rule_id"] for a in detect_error_rate_spike([positive])], ["AVAIL-002"])
        below = dict(positive, event_id=f"SIM-{111:032x}-0001", failed_requests=19)
        self.assertEqual(detect_error_rate_spike([below]), [])

    def test_avail003_requires_queue_depth_above_threshold_for_full_duration(self):
        events = [
            event(120, "queue_depth_observed", 0, service_ref="SIMSERVICE-service01",
                  queue_ref="SIMQUEUE-queue0001", queue_depth=1001),
            event(121, "queue_depth_observed", 300, service_ref="SIMSERVICE-service01",
                  queue_ref="SIMQUEUE-queue0001", queue_depth=1200),
        ]
        self.assertEqual([a["rule_id"] for a in detect_queue_backlog_growth(events)], ["AVAIL-003"])
        at_threshold = [dict(e, queue_depth=1000) for e in events]
        self.assertEqual(detect_queue_backlog_growth(at_threshold), [])

    def test_avail004_saturation_includes_exact_threshold_and_duration(self):
        events = [
            event(130, "capacity_observed", 0, service_ref="SIMSERVICE-service01", utilization_percent=90),
            event(131, "capacity_observed", 180, service_ref="SIMSERVICE-service01", utilization_percent=95),
        ]
        self.assertEqual([a["rule_id"] for a in detect_capacity_saturation(events)], ["AVAIL-004"])
        short = [events[0], dict(events[1], timestamp=(BASE + timedelta(seconds=179)).strftime("%Y-%m-%dT%H:%M:%SZ"))]
        self.assertEqual(detect_capacity_saturation(short), [])

    def test_avail005_requires_three_distinct_services_sharing_dependency(self):
        events = [
            event(i, "service_availability_observed", seconds,
                  service_ref=f"SIMSERVICE-service0{i-139}",
                  dependency_ref="SIMDEP-dependency01", availability_state="unavailable")
            for i, seconds in zip((140, 141, 142), (0, 150, 300))
        ]
        alerts = detect_dependency_availability_cascade(events)
        self.assertEqual([a["rule_id"] for a in alerts], ["AVAIL-005"])
        self.assertEqual(alerts[0]["distinct_service_count"], 3)
        separate = [dict(e, dependency_ref=f"SIMDEP-dependency0{i}") for i, e in enumerate(events, 1)]
        self.assertEqual(detect_dependency_availability_cascade(separate), [])

    def test_dispatch_is_deterministic_and_rejects_malformed_batches(self):
        events = [
            event(i, "service_latency_observed", i * 60,
                  service_ref="SIMSERVICE-service01", latency_ms=2500)
            for i in range(150, 155)
        ]
        self.assertEqual(detect_priority3_availability_rules(events),
                         detect_priority3_availability_rules(list(reversed(events))))
        with self.assertRaises(ValueError):
            detect_elevated_service_latency([dict(events[0], simulated=False), events[1]])


if __name__ == "__main__":
    unittest.main()
