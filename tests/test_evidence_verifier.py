"""Independent evidence replay tests; fictional events and baselines only."""

import copy
import unittest

from app.evidence_verifier import (
    build_detection_evidence,
    calculate_evidence_digest,
    verify_detection_evidence_batch,
)
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1


CONFIG = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}


def make_events():
    rows = []
    def add(username, kind, second, source="sim_src_01"):
        number = len(rows) + 1
        rows.append({
            "event_id": f"SIM-{number:032x}-0000",
            "username": username,
            "event_type": kind,
            "simulated_source_id": source,
            "timestamp": f"2026-01-15T{second}Z",
            "simulated": True,
        })
    # AUTH-001 and AUTH-002 share a source window, but only user 01 repeats.
    add("fictional_user_01", "login_failed", "09:00:00")
    add("fictional_user_01", "login_failed", "09:00:01")
    add("fictional_user_01", "login_failed", "09:00:02")
    add("fictional_user_02", "login_failed", "09:00:01")
    add("fictional_user_03", "login_failed", "09:00:02")
    # AUTH-003 violates both the fictional time and source baseline.
    add("fictional_user_01", "login_success", "20:00:00", "sim_src_03")
    # ACCOUNT-001.
    add("fictional_user_02", "mfa_failed", "10:00:00")
    add("fictional_user_02", "mfa_failed", "10:00:01")
    add("fictional_user_02", "mfa_failed", "10:00:02")
    # ACCOUNT-002.
    add("fictional_user_03", "password_reset_requested", "11:00:00")
    add("fictional_user_03", "password_reset_requested", "11:00:01")
    add("fictional_user_03", "password_reset_requested", "11:00:02")
    # ACCOUNT-003: strictly earlier failures followed by one lock.
    add("fictional_user_04", "login_failed", "12:00:00")
    add("fictional_user_04", "mfa_failed", "12:00:01")
    add("fictional_user_04", "login_failed", "12:00:02")
    add("fictional_user_04", "account_locked", "12:00:03")
    return rows


class IndependentEvidenceReplayTests(unittest.TestCase):
    def setUp(self):
        self.events = make_events()
        self.evidence = build_detection_evidence(
            self.events, CONFIG, FICTIONAL_LOGIN_BASELINES_V1
        )

    def verify(self, evidence=None, baseline=None, digest=None):
        return verify_detection_evidence_batch(
            self.events,
            self.evidence if evidence is None else evidence,
            CONFIG,
            FICTIONAL_LOGIN_BASELINES_V1 if baseline is None else baseline,
            trusted_expected_digest=digest,
        )

    def test_complete_batch_replays_all_six_rules(self):
        self.assertEqual({item["rule_id"] for item in self.evidence}, set(CONFIG))
        result = self.verify()
        self.assertEqual(result["replay_status"], "matched")
        self.assertEqual(result["status"], "replay_matched_integrity_unanchored_authenticity_unavailable")
        self.assertEqual(result["expected_alert_count"], result["supplied_alert_count"])

    def test_same_timestamp_auth001_events_are_all_included(self):
        events = copy.deepcopy(self.events[:3])
        for item in events:
            item["timestamp"] = "2026-01-15T09:00:00Z"
        evidence = build_detection_evidence(
            events, CONFIG, FICTIONAL_LOGIN_BASELINES_V1
        )
        auth001 = next(item for item in evidence if item["rule_id"] == "AUTH-001")
        self.assertEqual(auth001["observations"]["event_count"], 3)
        self.assertEqual(len(auth001["event_refs"]), 3)
        result = verify_detection_evidence_batch(
            events, evidence, CONFIG, FICTIONAL_LOGIN_BASELINES_V1
        )
        self.assertEqual(result["replay_status"], "matched")

    def test_changed_observation_is_rejected_by_independent_replay(self):
        changed = copy.deepcopy(self.evidence)
        changed[0]["observations"]["event_count"] += 1
        result = self.verify(changed)
        self.assertEqual(result["status"], "invalid")
        self.assertIn("INDEPENDENT_REPLAY_MISMATCH", result["reason_codes"])

    def test_missing_alert_is_rejected_as_incomplete_evidence_set(self):
        result = self.verify(self.evidence[:-1])
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["replay_status"], "mismatch")

    def test_out_of_batch_reference_is_unverifiable(self):
        changed = copy.deepcopy(self.evidence)
        changed[0]["event_refs"][0] = "SIM-" + "f" * 32 + "-0000"
        result = self.verify(changed)
        self.assertEqual(result["status"], "unverifiable")
        self.assertIn("EVIDENCE_INPUT_INVALID", result["reason_codes"])

    def test_baseline_change_changes_replay_result(self):
        changed_baseline = copy.deepcopy(FICTIONAL_LOGIN_BASELINES_V1)
        changed_baseline["accounts"]["fictional_user_01"]["permitted_utc_hour_ranges"] = [
            {"start_hour": 0, "end_hour": 24}
        ]
        result = verify_detection_evidence_batch(
            self.events, self.evidence, CONFIG, changed_baseline
        )
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["replay_status"], "mismatch")

    def test_separately_supplied_expected_digest_is_checked(self):
        digest = calculate_evidence_digest(self.evidence)
        result = self.verify(digest=digest)
        self.assertEqual(result["integrity_status"], "digest_match_against_supplied_expected_value")
        self.assertEqual(result["replay_status"], "matched")
        tampered = self.verify(digest="0" * 64)
        self.assertEqual(tampered["status"], "invalid")
        self.assertEqual(tampered["integrity_status"], "digest_mismatch")

    def test_missing_configuration_fails_closed_without_defaults(self):
        result = verify_detection_evidence_batch(
            self.events, self.evidence, {}, FICTIONAL_LOGIN_BASELINES_V1
        )
        self.assertEqual(result["status"], "unverifiable")
        self.assertEqual(result["replay_status"], "not_run")

    def test_legacy_or_unsupported_contract_is_not_verified(self):
        changed = copy.deepcopy(self.evidence)
        changed[0]["evidence_contract_version"] = "0.9"
        result = self.verify(changed)
        self.assertEqual(result["status"], "unverifiable")


if __name__ == "__main__":
    unittest.main()
