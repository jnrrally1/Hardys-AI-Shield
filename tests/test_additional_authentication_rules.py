"""Deterministic tests for the first additional authentication-rule batch."""
import unittest

from app.additional_rules.authentication import (
    detect_failure_burst_followed_by_success,
    detect_multi_account_success_source_fanout,
    detect_multi_source_success_account_fanout,
)


def event(number, username, event_type, source, timestamp):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "username": username,
        "event_type": event_type,
        "simulated_source_id": source,
        "timestamp": timestamp,
        "simulated": True,
    }


class AdditionalAuthenticationRuleTests(unittest.TestCase):
    def test_auth004_detects_failures_strictly_before_success(self):
        events = [
            event(1, "fictional_user_01", "login_failed", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(2, "fictional_user_01", "login_failed", "sim_src_02", "2026-01-01T10:01:00Z"),
            event(3, "fictional_user_01", "login_failed", "sim_src_03", "2026-01-01T10:04:59Z"),
            event(4, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:05:00Z"),
        ]
        alerts = detect_failure_burst_followed_by_success(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-004")
        self.assertEqual(alerts[0]["observed_value"], 3)
        self.assertEqual(set(alerts[0]["related_event_ids"]), {e["event_id"] for e in events})

    def test_auth004_excludes_failure_at_success_timestamp(self):
        events = [
            event(10, "fictional_user_01", "login_failed", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(11, "fictional_user_01", "login_failed", "sim_src_02", "2026-01-01T10:01:00Z"),
            event(12, "fictional_user_01", "mfa_failed", "sim_src_03", "2026-01-01T10:02:00Z"),
            event(13, "fictional_user_01", "login_failed", "sim_src_03", "2026-01-01T10:05:00Z"),
            event(14, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:05:00Z"),
        ]
        self.assertEqual(detect_failure_burst_followed_by_success(events), [])

    def test_auth004_inclusive_lower_boundary_and_outside_boundary(self):
        boundary = [
            event(20, "fictional_user_01", "login_failed", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(21, "fictional_user_01", "login_failed", "sim_src_02", "2026-01-01T10:01:00Z"),
            event(22, "fictional_user_01", "login_failed", "sim_src_03", "2026-01-01T10:00:01Z"),
            event(23, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:05:00Z"),
        ]
        self.assertEqual(len(detect_failure_burst_followed_by_success(boundary)), 1)
        outside = [dict(e) for e in boundary]
        outside[0]["timestamp"] = "2026-01-01T09:59:59Z"
        self.assertEqual(detect_failure_burst_followed_by_success(outside), [])

    def test_auth005_detects_distinct_accounts_from_one_source(self):
        events = [
            event(30, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(31, "fictional_user_02", "login_success", "sim_src_01", "2026-01-01T10:01:00Z"),
            event(32, "fictional_user_03", "login_success", "sim_src_01", "2026-01-01T10:05:00Z"),
        ]
        alerts = detect_multi_account_success_source_fanout(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-005")
        self.assertEqual(alerts[0]["observed_value"], 3)

    def test_auth005_same_account_repeats_do_not_meet_distinct_threshold(self):
        events = [
            event(40, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(41, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:01:00Z"),
            event(42, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:02:00Z"),
        ]
        self.assertEqual(detect_multi_account_success_source_fanout(events), [])

    def test_auth006_detects_distinct_sources_for_one_account(self):
        events = [
            event(50, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(51, "fictional_user_01", "login_success", "sim_src_02", "2026-01-01T10:03:00Z"),
            event(52, "fictional_user_01", "login_success", "sim_src_03", "2026-01-01T10:10:00Z"),
        ]
        alerts = detect_multi_source_success_account_fanout(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-006")
        self.assertEqual(alerts[0]["observed_value"], 3)

    def test_auth006_distinct_sources_outside_window_do_not_trigger(self):
        events = [
            event(60, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(61, "fictional_user_01", "login_success", "sim_src_02", "2026-01-01T10:05:00Z"),
            event(62, "fictional_user_01", "login_success", "sim_src_03", "2026-01-01T10:10:01Z"),
        ]
        self.assertEqual(detect_multi_source_success_account_fanout(events), [])

    def test_all_three_reject_malformed_batch_and_bad_parameters(self):
        malformed = [event(70, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:00:00Z")]
        malformed[0]["unexpected"] = "no"
        for detector in (
            detect_failure_burst_followed_by_success,
            detect_multi_account_success_source_fanout,
            detect_multi_source_success_account_fanout,
        ):
            with self.subTest(detector=detector.__name__):
                with self.assertRaises(ValueError):
                    detector(malformed)
        with self.assertRaises(ValueError):
            detect_failure_burst_followed_by_success([], threshold=True)
        with self.assertRaises(ValueError):
            detect_multi_account_success_source_fanout([], minimum_accounts=1)
        with self.assertRaises(ValueError):
            detect_multi_source_success_account_fanout([], time_window_seconds=0)

    def test_reordered_input_is_deterministic(self):
        events = [
            event(80, "fictional_user_01", "login_failed", "sim_src_01", "2026-01-01T10:00:00Z"),
            event(81, "fictional_user_01", "login_failed", "sim_src_02", "2026-01-01T10:01:00Z"),
            event(82, "fictional_user_01", "login_failed", "sim_src_03", "2026-01-01T10:02:00Z"),
            event(83, "fictional_user_01", "login_success", "sim_src_01", "2026-01-01T10:03:00Z"),
        ]
        self.assertEqual(
            detect_failure_burst_followed_by_success(events),
            detect_failure_burst_followed_by_success(list(reversed(events))),
        )


if __name__ == "__main__":
    unittest.main()
