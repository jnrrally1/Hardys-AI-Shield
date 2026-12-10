"""Full-catalogue smoke test for all 20 Priority 3 rules and alert contracts."""
import unittest
from datetime import datetime, timedelta, timezone

from app.priority3_dispatch import detect_all_priority3_rules

BASE = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)


def stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(n, kind, seconds, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001", "event_version": 4,
        "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": stamp(seconds), "simulated": True, **fields,
    }


def full_positive_corpus():
    s1, s2, s3, s4 = (
        "SIMSERVICE-service01", "SIMSERVICE-service02",
        "SIMSERVICE-service03", "SIMSERVICE-service04",
    )
    dep = "SIMDEP-dependency01"
    events = [
        event(1, "service_heartbeat_expected", 0, service_ref=s1, expected_at=stamp(0), grace_seconds=60),
    ]
    events += [
        event(i, "service_health_observed", seconds, service_ref=s1,
              health_state="unhealthy", failure_code="probe_failed")
        for i, seconds in zip((2, 3, 4), (100, 200, 300))
    ]
    events += [
        event(5, "resource_pressure_observed", 0, service_ref=s1, resource_kind="cpu", utilization_percent=91),
        event(6, "resource_pressure_observed", 300, service_ref=s1, resource_kind="cpu", utilization_percent=95),
    ]
    events += [
        event(i, "service_restart_observed", seconds, service_ref=s1, restart_reason="unexpected")
        for i, seconds in zip((7, 8, 9, 10), (0, 200, 400, 600))
    ]
    events.append(event(11, "dependency_health_observed", 0, service_ref=s1,
                        dependency_ref=dep, service_state="healthy", dependency_state="unavailable"))
    events += [
        event(i, "service_latency_observed", seconds, service_ref=s1, latency_ms=2500)
        for i, seconds in zip(range(12, 17), (0, 60, 120, 180, 300))
    ]
    events.append(event(17, "request_outcome_observed", 0, service_ref=s1,
                        total_requests=100, failed_requests=25))
    events += [
        event(18, "queue_depth_observed", 0, service_ref=s1, queue_ref="SIMQUEUE-queue0001", queue_depth=1200),
        event(19, "queue_depth_observed", 300, service_ref=s1, queue_ref="SIMQUEUE-queue0001", queue_depth=1300),
        event(20, "capacity_observed", 0, service_ref=s1, utilization_percent=90),
        event(21, "capacity_observed", 180, service_ref=s1, utilization_percent=95),
    ]
    events += [
        event(i, "service_availability_observed", seconds, service_ref=service,
              dependency_ref=dep, availability_state="unavailable")
        for i, (service, seconds) in enumerate(((s2, 0), (s3, 150), (s4, 300)), 22)
    ]
    events.append(event(25, "artifact_digest_observed", 0, artifact_ref="SIMART-artifact01",
                        observed_sha256="a" * 64, expected_sha256="b" * 64))
    events.append(event(26, "configuration_profile_observed", 0,
                        artifact_ref="SIMART-artifact02", baseline_ref="SIMBASE-baseline01",
                        observed_profile="profile_a", expected_profile="baseline_a"))
    events += [
        event(27, "audit_sequence_observed", 0, stream_ref="SIMSTREAM-stream01", sequence_number=1),
        event(28, "audit_sequence_observed", 1, stream_ref="SIMSTREAM-stream01", sequence_number=3),
    ]
    events.append(event(29, "evidence_digest_link_observed", 0, evidence_ref="SIMEVID-evidence01",
                        observed_previous_digest="a" * 64, expected_previous_digest="b" * 64))
    events.append(event(30, "policy_revision_observed", 0, policy_ref="SIMPOL-policy001",
                        observed_revision="revision_3", permitted_revisions=["revision_1", "revision_2"]))
    events.append(event(31, "telemetry_observation_expected", 0,
                        telemetry_source_ref="SIMTEL-source001", expected_at=stamp(0), grace_seconds=60))
    events.append(event(32, "telemetry_clock_observed", 121,
                        telemetry_source_ref="SIMTEL-source001",
                        source_timestamp=stamp(121), reference_timestamp=stamp(0)))
    events.append(event(33, "telemetry_ingestion_observed", 301,
                        telemetry_source_ref="SIMTEL-source001",
                        observed_at=stamp(0), ingested_at=stamp(301)))
    events += [
        event(i, "telemetry_source_state_observed", seconds,
              telemetry_source_ref="SIMTEL-source001", source_state="reset")
        for i, seconds in zip((34, 35, 36, 37), (200, 300, 400, 600))
    ]
    events += [
        event(38 + i, "monitoring_alert_observed", 1000 + i * 10,
              alert_fingerprint="SIMALERT-fingerprint01") for i in range(20)
    ]
    return events


class PriorityThreeCompleteDispatchTests(unittest.TestCase):
    def test_all_twenty_rules_emit_contract_validated_alerts(self):
        alerts = detect_all_priority3_rules(full_positive_corpus())
        self.assertEqual({a["rule_id"] for a in alerts}, {
            *(f"INFRA-{i:03d}" for i in range(1, 6)),
            *(f"AVAIL-{i:03d}" for i in range(1, 6)),
            *(f"INTEGRITY-{i:03d}" for i in range(1, 6)),
            *(f"MON-{i:03d}" for i in range(1, 6)),
        })
        self.assertEqual(len(alerts), 20)
        self.assertEqual(alerts, detect_all_priority3_rules(list(reversed(full_positive_corpus()))))


if __name__ == "__main__":
    unittest.main()
