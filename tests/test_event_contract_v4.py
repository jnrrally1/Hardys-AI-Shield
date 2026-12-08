"""Contract tests for Priority 3 v4 synthetic infrastructure events."""
import unittest

from app.event_contract_v4 import normalize_v4_event, normalize_v4_events


BASE = "2026-12-01T10:00:00Z"
FIELDS = {
    "service_heartbeat_expected": {"service_ref": "SIMSERVICE-service01", "expected_at": BASE, "grace_seconds": 60},
    "service_heartbeat_observed": {"service_ref": "SIMSERVICE-service01", "health_state": "healthy"},
    "service_health_observed": {"service_ref": "SIMSERVICE-service01", "health_state": "unhealthy", "failure_code": "probe_failed"},
    "resource_pressure_observed": {"service_ref": "SIMSERVICE-service01", "resource_kind": "cpu", "utilization_percent": 95},
    "service_restart_observed": {"service_ref": "SIMSERVICE-service01", "restart_reason": "unexpected"},
    "dependency_health_observed": {"service_ref": "SIMSERVICE-service01", "dependency_ref": "SIMDEP-dependency01", "service_state": "healthy", "dependency_state": "unavailable"},
    "service_latency_observed": {"service_ref": "SIMSERVICE-service01", "latency_ms": 5000},
    "request_outcome_observed": {"service_ref": "SIMSERVICE-service01", "total_requests": 100, "failed_requests": 25},
    "queue_depth_observed": {"service_ref": "SIMSERVICE-service01", "queue_ref": "SIMQUEUE-queue0001", "queue_depth": 1200},
    "capacity_observed": {"service_ref": "SIMSERVICE-service01", "utilization_percent": 95},
    "service_availability_observed": {"service_ref": "SIMSERVICE-service01", "dependency_ref": "SIMDEP-dependency01", "availability_state": "unavailable"},
    "artifact_digest_observed": {"artifact_ref": "SIMART-artifact01", "observed_sha256": "a" * 64, "expected_sha256": "b" * 64},
    "configuration_profile_observed": {"artifact_ref": "SIMART-artifact01", "baseline_ref": "SIMBASE-baseline01", "observed_profile": "profile_a", "expected_profile": "baseline_a"},
    "audit_sequence_observed": {"stream_ref": "SIMSTREAM-stream01", "sequence_number": 7},
    "evidence_digest_link_observed": {"evidence_ref": "SIMEVID-evidence01", "observed_previous_digest": "a" * 64, "expected_previous_digest": "b" * 64},
    "policy_revision_observed": {"policy_ref": "SIMPOL-policy001", "observed_revision": "revision_3", "permitted_revisions": ["revision_1", "revision_2"]},
    "telemetry_observation_expected": {"telemetry_source_ref": "SIMTEL-source001", "expected_at": BASE, "grace_seconds": 120},
    "telemetry_clock_observed": {"telemetry_source_ref": "SIMTEL-source001", "source_timestamp": BASE, "reference_timestamp": BASE},
    "telemetry_ingestion_observed": {"telemetry_source_ref": "SIMTEL-source001", "observed_at": BASE, "ingested_at": BASE},
    "telemetry_source_state_observed": {"telemetry_source_ref": "SIMTEL-source001", "source_state": "reset"},
    "monitoring_alert_observed": {"alert_fingerprint": "SIMALERT-fingerprint01"},
}


def event(number, kind, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001", "event_version": 4,
        "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": BASE, "simulated": True, **FIELDS[kind], **changes,
    }


class PriorityThreeContractTests(unittest.TestCase):
    def test_every_v4_event_type_has_an_exact_valid_shape(self):
        events = [event(i, kind) for i, kind in enumerate(FIELDS, 1)]
        for item in events:
            with self.subTest(event_type=item["event_type"]):
                self.assertEqual(normalize_v4_event(item), item)
        self.assertEqual(len(normalize_v4_events(events)), 20)

    def test_rejects_non_synthetic_wrong_version_and_extra_fields(self):
        valid = event(30, "service_heartbeat_observed")
        for invalid in (
            dict(valid, simulated=False),
            dict(valid, event_version=3),
            dict(valid, unexpected_payload="not-accepted"),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_v4_event(invalid)

    def test_rejects_invalid_digests_measurements_and_duplicate_ids(self):
        valid_digest = event(31, "artifact_digest_observed")
        with self.assertRaises(ValueError):
            normalize_v4_event(dict(valid_digest, observed_sha256="not-a-digest"))
        pressure = event(32, "resource_pressure_observed")
        with self.assertRaises(ValueError):
            normalize_v4_event(dict(pressure, utilization_percent=101))
        first = event(33, "service_heartbeat_observed")
        second = dict(first, event_type="service_health_observed", failure_code="probe_failed")
        with self.assertRaises(ValueError):
            normalize_v4_events([first, second])

    def test_rejects_unallowlisted_references_and_invalid_revision_lists(self):
        with self.assertRaises(ValueError):
            normalize_v4_event(event(34, "service_latency_observed", service_ref="real-host"))
        invalid = event(35, "policy_revision_observed", permitted_revisions=["revision_1", "revision_1"])
        with self.assertRaises(ValueError):
            normalize_v4_event(invalid)


if __name__ == "__main__":
    unittest.main()
