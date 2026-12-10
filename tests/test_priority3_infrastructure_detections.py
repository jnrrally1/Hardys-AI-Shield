"""Synthetic threshold, boundary and malformed-input tests for INFRA-001..005."""
import unittest
from datetime import datetime, timedelta, timezone

from app.priority3_detections import (
    detect_missing_service_heartbeat, detect_repeated_service_health_failures,
    detect_sustained_resource_pressure, detect_service_restart_churn,
    detect_dependency_state_inconsistency, detect_priority3_infrastructure_rules,
)

BASE = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
SERVICE = "SIMSERVICE-service01"


def event(n, kind, seconds, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001", "event_version": 4,
        "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True, **fields,
    }


class PriorityThreeInfrastructureTests(unittest.TestCase):
    def test_infra001_missing_heartbeat_and_inclusive_grace_boundary(self):
        expected = event(1, "service_heartbeat_expected", 0, service_ref=SERVICE,
                         expected_at=BASE.strftime("%Y-%m-%dT%H:%M:%SZ"), grace_seconds=60)
        alert = detect_missing_service_heartbeat([expected])
        self.assertEqual([a["rule_id"] for a in alert], ["INFRA-001"])
        observed = event(2, "service_heartbeat_observed", 60, service_ref=SERVICE,
                         health_state="degraded")
        self.assertEqual(detect_missing_service_heartbeat([expected, observed]), [])

    def test_infra002_requires_consecutive_failures_within_inclusive_window(self):
        failures = [
            event(i, "service_health_observed", seconds, service_ref=SERVICE,
                  health_state="unhealthy", failure_code="probe_failed")
            for i, seconds in enumerate((0, 150, 300), 10)
        ]
        alerts = detect_repeated_service_health_failures(failures)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "INFRA-002")
        self.assertEqual(alerts[0]["count"], 3)
        self.assertEqual(detect_repeated_service_health_failures(failures[:2]), [])
        healthy = event(20, "service_health_observed", 151, service_ref=SERVICE,
                       health_state="healthy", failure_code="unexpected_state")
        self.assertEqual(detect_repeated_service_health_failures(failures[:2] + [healthy, failures[2]]), [])

    def test_infra003_requires_above_threshold_for_full_duration(self):
        events = [
            event(30, "resource_pressure_observed", 0, service_ref=SERVICE,
                  resource_kind="cpu", utilization_percent=91),
            event(31, "resource_pressure_observed", 300, service_ref=SERVICE,
                  resource_kind="cpu", utilization_percent=95),
        ]
        alerts = detect_sustained_resource_pressure(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "INFRA-003")
        at_threshold = [dict(e, utilization_percent=90) for e in events]
        self.assertEqual(detect_sustained_resource_pressure(at_threshold), [])
        short = [events[0], dict(events[1], timestamp=(BASE + timedelta(seconds=299)).strftime("%Y-%m-%dT%H:%M:%SZ"))]
        self.assertEqual(detect_sustained_resource_pressure(short), [])

    def test_infra004_restart_churn_uses_inclusive_window(self):
        events = [
            event(i, "service_restart_observed", seconds, service_ref=SERVICE,
                  restart_reason="unexpected")
            for i, seconds in enumerate((0, 200, 400, 600), 40)
        ]
        alerts = detect_service_restart_churn(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "INFRA-004")
        self.assertEqual(alerts[0]["count"], 4)
        self.assertEqual(detect_service_restart_churn(events[:3]), [])

    def test_infra005_flags_healthy_service_with_unavailable_dependency(self):
        event_data = event(50, "dependency_health_observed", 0,
            service_ref=SERVICE, dependency_ref="SIMDEP-dependency01",
            service_state="healthy", dependency_state="unavailable")
        alerts = detect_dependency_state_inconsistency([event_data])
        self.assertEqual([a["rule_id"] for a in alerts], ["INFRA-005"])
        self.assertEqual(detect_dependency_state_inconsistency([
            dict(event_data, dependency_state="healthy")]), [])

    def test_dispatch_is_deterministic_and_rejects_invalid_event_batches(self):
        events = [
            event(60, "service_restart_observed", 0, service_ref=SERVICE, restart_reason="unexpected"),
            event(61, "service_restart_observed", 200, service_ref=SERVICE, restart_reason="unexpected"),
            event(62, "service_restart_observed", 400, service_ref=SERVICE, restart_reason="unexpected"),
            event(63, "service_restart_observed", 600, service_ref=SERVICE, restart_reason="unexpected"),
        ]
        self.assertEqual(detect_priority3_infrastructure_rules(events),
                         detect_priority3_infrastructure_rules(list(reversed(events))))
        invalid = dict(events[0], simulated=False)
        with self.assertRaises(ValueError):
            detect_service_restart_churn([events[0], invalid])


if __name__ == "__main__":
    unittest.main()
