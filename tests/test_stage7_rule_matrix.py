"""Stage 7.2 boundary matrix for all six fictional detection rules.

All fixtures are deterministic, synthetic, and processed offline.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import unittest

from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_multiple_account_failures,
    detect_repeated_failed_logins,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
    detect_unusual_logins,
)
from app.evaluation import run_all_detectors
from app.evaluation_scenarios import VALID_SCENARIOS
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1


BASE = datetime(2026, 3, 1, tzinfo=timezone.utc)


def event(number, kind, second, username="fictional_user_01", source="sim_src_01"):
    timestamp = BASE + timedelta(seconds=second)
    return {
        "event_id": f"SIM-{number:032d}-0001",
        "username": username,
        "event_type": kind,
        "simulated_source_id": source,
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


class SixRuleEvaluationMatrixTests(unittest.TestCase):
    def test_auth001_threshold_and_inclusive_300_second_boundary(self):
        exact = [event(i, "login_failed", second) for i, second in enumerate((0, 150, 300), 1)]
        alert = detect_repeated_failed_logins(exact)[0]
        self.assertEqual(alert["count"], 3)
        self.assertEqual(alert["related_event_ids"], [row["event_id"] for row in exact])
        self.assertEqual(alert["detection_timestamp"], exact[-1]["timestamp"])

        below = [event(i, "login_failed", second) for i, second in enumerate((0, 150), 10)]
        outside = [event(i, "login_failed", second) for i, second in enumerate((0, 150, 301), 20)]
        self.assertEqual(detect_repeated_failed_logins(below), [])
        self.assertEqual(detect_repeated_failed_logins(outside), [])

        above = [event(i, "login_failed", second) for i, second in enumerate((0, 150, 300, 301), 30)]
        self.assertEqual(detect_repeated_failed_logins(above)[0]["count"], 3)
        self.assertEqual(detect_repeated_failed_logins(list(reversed(above))),
                         detect_repeated_failed_logins(above))

    def test_auth002_counts_distinct_accounts_not_events_and_isolates_sources(self):
        exact = [
            event(40, "login_failed", 0, "fictional_user_01"),
            event(41, "login_failed", 150, "fictional_user_02"),
            event(42, "login_failed", 300, "fictional_user_03"),
        ]
        alert = detect_multiple_account_failures(exact)[0]
        self.assertEqual(alert["distinct_account_count"], 3)
        self.assertEqual(alert["count"], 3)
        self.assertEqual(alert["related_event_ids"], [row["event_id"] for row in exact])

        repeated_one_account = [
            event(43, "login_failed", 0, "fictional_user_01"),
            event(44, "login_failed", 150, "fictional_user_01"),
            event(45, "login_failed", 300, "fictional_user_01"),
        ]
        split_sources = [
            event(46, "login_failed", 0, "fictional_user_01", "sim_src_01"),
            event(47, "login_failed", 150, "fictional_user_02", "sim_src_02"),
            event(48, "login_failed", 300, "fictional_user_03", "sim_src_03"),
        ]
        outside = [
            event(49, "login_failed", 0, "fictional_user_01"),
            event(50, "login_failed", 150, "fictional_user_02"),
            event(51, "login_failed", 301, "fictional_user_03"),
        ]
        self.assertEqual(detect_multiple_account_failures(repeated_one_account), [])
        self.assertEqual(detect_multiple_account_failures(split_sources), [])
        self.assertEqual(detect_multiple_account_failures(outside), [])

        above = exact + [event(52, "login_failed", 300, "fictional_user_04")]
        self.assertEqual(detect_multiple_account_failures(above)[0]["distinct_account_count"], 4)

    def test_auth003_baseline_match_time_deviation_source_deviation_and_combined(self):
        baseline_match = event(60, "login_success", 9 * 3600)
        outside_time = event(61, "login_success", 20 * 3600)
        outside_source = event(62, "login_success", 9 * 3600, source="sim_src_02")
        combined = event(63, "login_success", 20 * 3600, source="sim_src_02")
        rows = [baseline_match, outside_time, outside_source, combined]
        alerts = detect_unusual_logins(rows, deepcopy(FICTIONAL_LOGIN_BASELINES_V1))
        # AUTH-003 output is sorted by detection timestamp, not input order.
        by_event_id = {item["related_event_ids"][0]: item["deviation_codes"] for item in alerts}
        self.assertEqual(set(by_event_id), {
            outside_time["event_id"], outside_source["event_id"], combined["event_id"]
        })
        self.assertEqual(by_event_id[outside_time["event_id"]], ["outside_permitted_utc_hours"])
        self.assertEqual(by_event_id[outside_source["event_id"]], ["unapproved_simulated_source_id"])
        self.assertEqual(by_event_id[combined["event_id"]],
                         ["outside_permitted_utc_hours", "unapproved_simulated_source_id"])
        self.assertEqual(detect_unusual_logins([baseline_match],
                                               deepcopy(FICTIONAL_LOGIN_BASELINES_V1)), [])

    def test_account001_threshold_and_inclusive_600_second_boundary(self):
        exact = [event(i, "mfa_failed", second) for i, second in enumerate((0, 300, 600), 70)]
        alert = detect_repeated_mfa_failures(exact)[0]
        self.assertEqual(alert["count"], 3)
        self.assertEqual(alert["related_event_ids"], [row["event_id"] for row in exact])

        below = [event(i, "mfa_failed", second) for i, second in enumerate((0, 300), 80)]
        outside = [event(i, "mfa_failed", second) for i, second in enumerate((0, 300, 601), 90)]
        self.assertEqual(detect_repeated_mfa_failures(below), [])
        self.assertEqual(detect_repeated_mfa_failures(outside), [])

        above = exact + [event(99, "mfa_failed", 600)]
        self.assertEqual(detect_repeated_mfa_failures(above)[0]["count"], 4)

    def test_account002_threshold_and_inclusive_3600_second_boundary(self):
        exact = [event(i, "password_reset_requested", second)
                 for i, second in enumerate((0, 1800, 3600), 100)]
        alert = detect_repeated_password_reset_requests(exact)[0]
        self.assertEqual(alert["count"], 3)
        self.assertEqual(alert["related_event_ids"], [row["event_id"] for row in exact])

        below = [event(i, "password_reset_requested", second)
                 for i, second in enumerate((0, 1800), 110)]
        outside = [event(i, "password_reset_requested", second)
                   for i, second in enumerate((0, 1800, 3601), 120)]
        self.assertEqual(detect_repeated_password_reset_requests(below), [])
        self.assertEqual(detect_repeated_password_reset_requests(outside), [])

        above = exact + [event(129, "password_reset_requested", 3600)]
        self.assertEqual(detect_repeated_password_reset_requests(above)[0]["count"], 4)

    def test_account003_requires_three_strictly_earlier_failures_in_300_seconds(self):
        exact = [
            event(130, "login_failed", 0),
            event(131, "mfa_failed", 150),
            event(132, "login_failed", 299),
            event(133, "account_locked", 300),
        ]
        alert = detect_account_lock_after_auth_failures(exact)[0]
        self.assertEqual(alert["failure_count"], 3)
        self.assertEqual(alert["related_event_ids"], [row["event_id"] for row in exact])

        # A failure at the lock timestamp is not strictly earlier.
        same_timestamp = [
            event(134, "login_failed", 0),
            event(135, "login_failed", 150),
            event(136, "mfa_failed", 300),
            event(137, "account_locked", 300),
        ]
        # Nor does a failure exactly outside the inclusive lower boundary count.
        outside = [
            event(138, "login_failed", 0),
            event(139, "mfa_failed", 150),
            event(140, "login_failed", 301),
            event(141, "account_locked", 301),
        ]
        self.assertEqual(detect_account_lock_after_auth_failures(same_timestamp), [])
        self.assertEqual(detect_account_lock_after_auth_failures(outside), [])

    def test_cross_rule_interactions_match_frozen_expected_rule_sets(self):
        for scenario_id, expected_rule_ids in (
            ("V16", {"AUTH-001", "ACCOUNT-003"}),
            ("V17", {"ACCOUNT-001", "ACCOUNT-003"}),
        ):
            scenario = next(item for item in VALID_SCENARIOS if item["scenario_id"] == scenario_id)
            outputs = run_all_detectors(deepcopy(scenario["events"]))
            actual_rule_ids = {rule_id for rule_id, alerts in outputs.items() if alerts}
            self.assertEqual(actual_rule_ids, expected_rule_ids, scenario_id)
            for rule_id in outputs:
                self.assertEqual(outputs[rule_id], scenario["expected_alerts"][rule_id], scenario_id)

    def test_every_rule_rejects_the_whole_batch_when_a_late_event_is_invalid(self):
        valid_prefix = [event(150, "login_failed", 0), event(151, "login_failed", 1)]
        malformed = dict(event(152, "login_failed", 2), simulated=False)
        invalid_batch = [*valid_prefix, malformed]
        invocations = (
            lambda rows: detect_repeated_failed_logins(rows),
            lambda rows: detect_multiple_account_failures(rows),
            lambda rows: detect_unusual_logins(rows, deepcopy(FICTIONAL_LOGIN_BASELINES_V1)),
            lambda rows: detect_repeated_mfa_failures(rows),
            lambda rows: detect_repeated_password_reset_requests(rows),
            lambda rows: detect_account_lock_after_auth_failures(rows),
        )
        for invoke in invocations:
            with self.subTest(detector=invoke.__code__.co_firstlineno):
                with self.assertRaises(ValueError):
                    invoke(invalid_batch)


if __name__ == "__main__":
    unittest.main()
