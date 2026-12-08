"""Synthetic tests for INTEGRITY-001..005 and MON-001..005."""
import unittest
from datetime import datetime, timedelta, timezone

from app.priority3_detections import (
    detect_artifact_digest_mismatch, detect_configuration_baseline_drift,
    detect_audit_sequence_gaps, detect_evidence_digest_link_mismatch,
    detect_unexpected_policy_revision, detect_telemetry_source_gap,
    detect_telemetry_clock_skew, detect_telemetry_ingestion_lag,
    detect_telemetry_reset_churn, detect_monitoring_alert_storm,
    detect_priority3_integrity_rules, detect_priority3_monitoring_rules,
)

BASE = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)


def stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(n, kind, seconds, **fields):
    return {
        "event_id": f"SIM-{n:032x}-0001", "event_version": 4,
        "event_type": kind, "simulated_source_id": "sim_src_01",
        "timestamp": stamp(seconds), "simulated": True, **fields,
    }


class PriorityThreeIntegrityMonitoringTests(unittest.TestCase):
    def test_integrity001_digest_mismatch_is_only_a_comparison_indicator(self):
        e = event(200, "artifact_digest_observed", 0, artifact_ref="SIMART-artifact01",
                  observed_sha256="a" * 64, expected_sha256="b" * 64)
        alerts = detect_artifact_digest_mismatch([e])
        self.assertEqual([a["rule_id"] for a in alerts], ["INTEGRITY-001"])
        self.assertIn("authenticity is not established", alerts[0]["message"])
        self.assertEqual(detect_artifact_digest_mismatch([
            dict(e, observed_sha256="b" * 64)]), [])

    def test_integrity002_detects_configuration_profile_drift(self):
        e = event(201, "configuration_profile_observed", 0,
                  artifact_ref="SIMART-artifact01", baseline_ref="SIMBASE-baseline01",
                  observed_profile="profile_a", expected_profile="baseline_a")
        self.assertEqual([a["rule_id"] for a in detect_configuration_baseline_drift([e])],
                         ["INTEGRITY-002"])
        self.assertEqual(detect_configuration_baseline_drift([
            dict(e, observed_profile="baseline_a")]), [])

    def test_integrity003_detects_only_gaps_between_observed_sequence_numbers(self):
        events = [
            event(202, "audit_sequence_observed", 0, stream_ref="SIMSTREAM-stream01", sequence_number=1),
            event(203, "audit_sequence_observed", 1, stream_ref="SIMSTREAM-stream01", sequence_number=2),
            event(204, "audit_sequence_observed", 2, stream_ref="SIMSTREAM-stream01", sequence_number=5),
        ]
        alerts = detect_audit_sequence_gaps(events)
        self.assertEqual([a["rule_id"] for a in alerts], ["INTEGRITY-003"])
        self.assertEqual(alerts[0]["missing_sequence_count"], 2)
        self.assertEqual(detect_audit_sequence_gaps(events[:2]), [])

    def test_integrity004_digest_link_mismatch_and_integrity005_revision_allowlist(self):
        link = event(205, "evidence_digest_link_observed", 0,
                     evidence_ref="SIMEVID-evidence01",
                     observed_previous_digest="a" * 64, expected_previous_digest="b" * 64)
        self.assertEqual([a["rule_id"] for a in detect_evidence_digest_link_mismatch([link])],
                         ["INTEGRITY-004"])
        policy = event(206, "policy_revision_observed", 0, policy_ref="SIMPOL-policy001",
                       observed_revision="revision_3", permitted_revisions=["revision_1", "revision_2"])
        self.assertEqual([a["rule_id"] for a in detect_unexpected_policy_revision([policy])],
                         ["INTEGRITY-005"])
        self.assertEqual(detect_unexpected_policy_revision([
            dict(policy, permitted_revisions=["revision_1", "revision_2", "revision_3"])]), [])

    def test_mon001_missing_telemetry_and_inclusive_grace_boundary(self):
        expected = event(207, "telemetry_observation_expected", 0,
                         telemetry_source_ref="SIMTEL-source001", expected_at=stamp(0), grace_seconds=60)
        self.assertEqual([a["rule_id"] for a in detect_telemetry_source_gap([expected])], ["MON-001"])
        observed = event(208, "telemetry_source_state_observed", 60,
                         telemetry_source_ref="SIMTEL-source001", source_state="degraded")
        self.assertEqual(detect_telemetry_source_gap([expected, observed]), [])

    def test_mon002_clock_skew_and_mon003_ingestion_lag(self):
        clock = event(209, "telemetry_clock_observed", 121,
                      telemetry_source_ref="SIMTEL-source001",
                      source_timestamp=stamp(121), reference_timestamp=stamp(0))
        self.assertEqual([a["rule_id"] for a in detect_telemetry_clock_skew([clock])], ["MON-002"])
        ingestion = event(210, "telemetry_ingestion_observed", 301,
                          telemetry_source_ref="SIMTEL-source001",
                          observed_at=stamp(0), ingested_at=stamp(301))
        self.assertEqual([a["rule_id"] for a in detect_telemetry_ingestion_lag([ingestion])],
                         ["MON-003"])
        self.assertEqual(detect_telemetry_ingestion_lag([
            dict(ingestion, ingested_at=stamp(300))]), [])

    def test_mon004_reset_churn_and_mon005_alert_storm(self):
        resets = [
            event(i, "telemetry_source_state_observed", seconds,
                  telemetry_source_ref="SIMTEL-source001", source_state="reset")
            for i, seconds in enumerate((0, 200, 400, 600), 220)
        ]
        self.assertEqual([a["rule_id"] for a in detect_telemetry_reset_churn(resets)], ["MON-004"])
        storm = [
            event(230 + i, "monitoring_alert_observed", i * 15,
                  alert_fingerprint="SIMALERT-fingerprint01") for i in range(20)
        ]
        self.assertEqual([a["rule_id"] for a in detect_monitoring_alert_storm(storm)], ["MON-005"])
        self.assertEqual(detect_monitoring_alert_storm(storm[:19]), [])

    def test_dispatchers_are_deterministic_and_malformed_batches_fail_closed(self):
        events = [
            event(260, "artifact_digest_observed", 0, artifact_ref="SIMART-artifact01",
                  observed_sha256="a" * 64, expected_sha256="b" * 64),
            event(261, "configuration_profile_observed", 1,
                  artifact_ref="SIMART-artifact02", baseline_ref="SIMBASE-baseline01",
                  observed_profile="profile_a", expected_profile="baseline_a"),
        ]
        self.assertEqual(detect_priority3_integrity_rules(events),
                         detect_priority3_integrity_rules(list(reversed(events))))
        monitor = [
            event(262, "telemetry_clock_observed", 121, telemetry_source_ref="SIMTEL-source001",
                  source_timestamp=stamp(121), reference_timestamp=stamp(0))
        ]
        self.assertEqual(detect_priority3_monitoring_rules(monitor),
                         detect_priority3_monitoring_rules(list(reversed(monitor))))
        with self.assertRaises(ValueError):
            detect_artifact_digest_mismatch([dict(events[0], simulated=False)])


if __name__ == "__main__":
    unittest.main()
