"""Synthetic tests for the first two Priority 1 batches."""
import unittest
from datetime import datetime, timedelta, timezone

from app.additional_detections import (
    detect_failed_login_then_success, detect_multi_account_success_fanout,
    detect_single_account_source_fanout, detect_recovery_then_login,
    detect_multi_account_lockout_wave, detect_cross_source_recovery_fanout,
)


BASE = datetime(2026, 4, 1, 9, 0, 0, tzinfo=timezone.utc)


def event(n, username, event_type, source, seconds):
    return {
        "event_id": f"SIM-{n:032x}-0001", "username": username,
        "event_type": event_type, "simulated_source_id": source,
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


class PriorityOneBatchTests(unittest.TestCase):
    def test_auth004_prior_failures_then_success_inclusive_lower_edge(self):
        events = [event(i, "fictional_user_01", "login_failed", "sim_src_01", t)
                  for i, t in enumerate((1, 101, 300), 1)]
        events.append(event(4, "fictional_user_01", "login_success", "sim_src_01", 300))
        self.assertEqual(detect_failed_login_then_success(events), [])

        events[-1]["timestamp"] = (BASE + timedelta(seconds=301)).strftime("%Y-%m-%dT%H:%M:%SZ")
        alerts = detect_failed_login_then_success(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-004")
        self.assertEqual(alerts[0]["count"], 3)

    def test_auth004_excludes_failure_at_same_timestamp_as_success(self):
        events = [event(i, "fictional_user_01", "login_failed", "sim_src_01", t)
                  for i, t in enumerate((1, 2), 1)]
        events += [event(3, "fictional_user_01", "login_failed", "sim_src_01", 10),
                   event(4, "fictional_user_01", "login_success", "sim_src_02", 10)]
        self.assertEqual(detect_failed_login_then_success(events), [])

    def test_auth005_counts_distinct_accounts_not_event_rows(self):
        events = [event(10, "fictional_user_01", "login_success", "sim_src_01", 0),
                  event(11, "fictional_user_01", "login_success", "sim_src_01", 10),
                  event(12, "fictional_user_02", "login_success", "sim_src_01", 20)]
        self.assertEqual(detect_multi_account_success_fanout(events), [])
        events.append(event(13, "fictional_user_03", "login_success", "sim_src_01", 300))
        self.assertEqual(len(detect_multi_account_success_fanout(events)), 1)

    def test_auth006_counts_distinct_sources_not_event_rows(self):
        events = [event(20, "fictional_user_01", "login_success", "sim_src_01", 0),
                  event(21, "fictional_user_01", "login_success", "sim_src_01", 10),
                  event(22, "fictional_user_01", "login_success", "sim_src_02", 20)]
        self.assertEqual(detect_single_account_source_fanout(events), [])
        events.append(event(23, "fictional_user_01", "login_success", "sim_src_03", 600))
        self.assertEqual(len(detect_single_account_source_fanout(events)), 1)

    def test_account004_reports_cooccurrence_not_reset_success(self):
        events = [event(30, "fictional_user_01", "password_reset_requested", "sim_src_01", 0),
                  event(31, "fictional_user_01", "login_success", "sim_src_02", 1800)]
        alerts = detect_recovery_then_login(events)
        self.assertEqual(len(alerts), 1)
        self.assertIn("completion", alerts[0]["message"])

    def test_account005_requires_distinct_accounts(self):
        events = [event(40, "fictional_user_01", "account_locked", "sim_src_01", 0),
                  event(41, "fictional_user_01", "account_locked", "sim_src_02", 10),
                  event(42, "fictional_user_02", "account_locked", "sim_src_01", 20)]
        self.assertEqual(detect_multi_account_lockout_wave(events), [])
        events.append(event(43, "fictional_user_03", "account_locked", "sim_src_03", 300))
        self.assertEqual(len(detect_multi_account_lockout_wave(events)), 1)

    def test_account006_requires_distinct_sources(self):
        events = [event(50, "fictional_user_01", "password_reset_requested", "sim_src_01", 0),
                  event(51, "fictional_user_01", "password_reset_requested", "sim_src_01", 10),
                  event(52, "fictional_user_01", "password_reset_requested", "sim_src_02", 20)]
        self.assertEqual(detect_cross_source_recovery_fanout(events), [])
        events.append(event(53, "fictional_user_01", "password_reset_requested", "sim_src_03", 3600))
        self.assertEqual(len(detect_cross_source_recovery_fanout(events)), 1)

    def test_all_six_detectors_reject_malformed_batch(self):
        valid = event(60, "fictional_user_01", "login_success", "sim_src_01", 0)
        invalid = dict(valid)
        invalid["simulated"] = False
        detectors = (
            detect_failed_login_then_success, detect_multi_account_success_fanout,
            detect_single_account_source_fanout, detect_recovery_then_login,
            detect_multi_account_lockout_wave, detect_cross_source_recovery_fanout,
        )
        for detector in detectors:
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_input_order_does_not_change_results(self):
        events = [event(i, f"fictional_user_0{i}", "login_success", "sim_src_01", i)
                  for i in (1, 2, 3)]
        forward = detect_multi_account_success_fanout(events)
        reverse = detect_multi_account_success_fanout(list(reversed(events)))
        self.assertEqual(forward, reverse)


if __name__ == "__main__":
    unittest.main()
