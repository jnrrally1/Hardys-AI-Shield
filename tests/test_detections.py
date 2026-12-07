"""Strict event-contract and existing detection tests; fictional fixtures only."""

import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.detections import detect_repeated_failed_logins
from app.detections import detect_multiple_account_failures
from app.log_parser import normalize_event, normalize_events, VALID_EVENT_TYPES


def event(event_id=None, username="fictional_user_01", event_type="login_failed", **changes):
    result = {
        "event_id": f"SIM-{uuid4().hex}-0001",
        "username": username,
        "event_type": event_type,
        "simulated_source_id": "sim_src_01",
        "timestamp": "2026-01-15T09:00:00Z",
        "simulated": True,
    }
    if event_id is not None:
        result["event_id"] = event_id
    result.update(changes)
    return result


def timed_event(index, username, seconds, source="sim_src_01", event_type="login_failed"):
    base = datetime(2026, 1, 15, 9, 0, 0, tzinfo=timezone.utc)
    item = event(
        event_id=f"SIM-{index:032x}-0001",
        username=username,
        event_type=event_type,
        timestamp=(base + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    item["simulated_source_id"] = source
    return item


class StrictEventContractTests(unittest.TestCase):
    def test_each_approved_event_type_is_valid(self):
        for kind in VALID_EVENT_TYPES:
            with self.subTest(kind=kind):
                self.assertEqual(normalize_event(event(event_type=kind))["event_type"], kind)

    def test_exactly_six_fields_are_allowed(self):
        item = event()
        item["source_ip"] = "192.0.2.1"
        with self.assertRaises(ValueError):
            normalize_event(item)
        del item["source_ip"]
        for field in tuple(item):
            malformed = dict(item)
            del malformed[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                normalize_event(malformed)

    def test_rejects_invalid_types_values_accounts_and_sources(self):
        invalids = [
            {"event_id": "bad"}, {"username": "fictional_user_99"},
            {"event_type": "unknown"}, {"simulated_source_id": "real-host"},
            {"simulated": 1}, {"username": None}, {"timestamp": 3},
        ]
        for change in invalids:
            with self.subTest(change=tuple(change)), self.assertRaises(ValueError):
                normalize_event(event(**change))

    def test_rejects_non_dictionary_and_empty_or_whitespace_values(self):
        for malformed in (None, "not an event", [], 42):
            with self.subTest(kind=type(malformed).__name__), self.assertRaises(ValueError):
                normalize_event(malformed)
        for field in ("event_id", "username", "event_type", "simulated_source_id", "timestamp"):
            for value in ("", " \t"):
                with self.subTest(field=field, value=repr(value)), self.assertRaises(ValueError):
                    normalize_event(event(**{field: value}))

    def test_username_whitespace_and_case_are_normalized(self):
        self.assertEqual(normalize_event(event(username="  FICTIONAL_USER_01 "))["username"], "fictional_user_01")

    def test_timestamp_must_be_real_canonical_utc(self):
        for value in ("2026-01-15T09:00:00+00:00", "2026-01-15T09:00:00", "2026-13-15T09:00:00Z"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_event(event(timestamp=value))

    def test_non_simulated_duplicate_and_malformed_batches_are_rejected(self):
        item = event()
        with self.assertRaises(ValueError):
            normalize_event(event(simulated=False))
        with self.assertRaises(ValueError):
            normalize_events([item, dict(item)])
        for value in (None, "bad", {}):
            with self.subTest(value=type(value).__name__), self.assertRaises(ValueError):
                normalize_events(value)


class ExistingDetectionTests(unittest.TestCase):
    def test_threshold_boundary_and_rule_id(self):
        items = [event() for _ in range(3)]
        self.assertEqual(detect_repeated_failed_logins(items[:2]), [])
        result = detect_repeated_failed_logins(items)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["rule_id"], "AUTH-001")
        self.assertEqual(result[0]["count"], 3)

    def test_multiple_usernames_and_normalization(self):
        items = [event(username=" Fictional_User_01 "), event(username="FICTIONAL_USER_01"), event(username="fictional_user_02")]
        result = detect_repeated_failed_logins(items, threshold=2)
        self.assertEqual([(row["username"], row["count"]) for row in result], [("fictional_user_01", 2)])

    def test_events_outside_window_do_not_combine(self):
        items = [event(timestamp="2026-01-15T09:00:00Z"), event(timestamp="2026-01-15T09:05:01Z")]
        self.assertEqual(detect_repeated_failed_logins(items, threshold=2), [])

    def test_invalid_threshold_and_window(self):
        for value in (0, -1, True, 1.5, "3"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                detect_repeated_failed_logins([], threshold=value)
        for value in (0, -1, True, 1.5, "10"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                detect_repeated_failed_logins([], time_window_seconds=value)

    def test_detector_rejects_invalid_events_before_counting(self):
        for invalid in ([event(simulated=False)], [{"username": "fictional_user_01"}], ["not an event"]):
            with self.subTest(invalid=type(invalid[0]).__name__), self.assertRaises(ValueError):
                detect_repeated_failed_logins(invalid)

    def test_auth_001_original_interface_and_behavior_remain_unchanged(self):
        items = [timed_event(index, "fictional_user_01", index) for index in range(1, 4)]
        result = detect_repeated_failed_logins(items, threshold=3, time_window_seconds=300)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["rule_id"], "AUTH-001")
        self.assertEqual(result[0]["count"], 3)


class MultipleAccountDetectionTests(unittest.TestCase):
    def test_exact_threshold_and_higher_threshold(self):
        three = [
            timed_event(1, "fictional_user_01", 0),
            timed_event(2, "fictional_user_02", 1),
            timed_event(3, "fictional_user_03", 2),
        ]
        alert = detect_multiple_account_failures(three)[0]
        self.assertEqual(alert["distinct_account_count"], 3)
        self.assertEqual(alert["rule_id"], "AUTH-002")
        self.assertEqual(detect_multiple_account_failures(three, minimum_accounts=4), [])
        four = three + [timed_event(4, "fictional_user_04", 3)]
        self.assertEqual(detect_multiple_account_failures(four, minimum_accounts=4)[0]["distinct_account_count"], 4)

    def test_repeated_failures_from_only_one_or_two_accounts_do_not_trigger(self):
        one_account = [timed_event(i, "fictional_user_01", i) for i in range(1, 8)]
        two_accounts = [
            timed_event(i, "fictional_user_01" if i % 2 else "fictional_user_02", i)
            for i in range(1, 8)
        ]
        self.assertEqual(detect_multiple_account_failures(one_account), [])
        self.assertEqual(detect_multiple_account_failures(two_accounts), [])

    def test_different_sources_are_never_combined_and_results_are_source_sorted(self):
        split = [
            timed_event(1, "fictional_user_01", 0, "sim_src_01"),
            timed_event(2, "fictional_user_02", 1, "sim_src_01"),
            timed_event(3, "fictional_user_03", 2, "sim_src_02"),
        ]
        self.assertEqual(detect_multiple_account_failures(split), [])
        qualifying = split + [
            timed_event(4, "fictional_user_01", 3, "sim_src_02"),
            timed_event(5, "fictional_user_02", 4, "sim_src_02"),
            timed_event(6, "fictional_user_03", 5, "sim_src_01"),
        ]
        result = detect_multiple_account_failures(qualifying)
        self.assertEqual([alert["related_event_ids"] for alert in result], [
            [qualifying[0]["event_id"], qualifying[1]["event_id"], qualifying[5]["event_id"]],
            [qualifying[2]["event_id"], qualifying[3]["event_id"], qualifying[4]["event_id"]],
        ])
        self.assertEqual(result, detect_multiple_account_failures(list(reversed(qualifying))))

    def test_299_300_and_301_second_window_boundaries(self):
        inside_299 = [
            timed_event(1, "fictional_user_01", 0),
            timed_event(2, "fictional_user_02", 149),
            timed_event(3, "fictional_user_03", 299),
        ]
        at_300 = [
            timed_event(4, "fictional_user_01", 0),
            timed_event(5, "fictional_user_02", 150),
            timed_event(6, "fictional_user_03", 300),
        ]
        outside_301 = [
            timed_event(7, "fictional_user_01", 0),
            timed_event(8, "fictional_user_02", 150),
            timed_event(9, "fictional_user_03", 301),
        ]
        self.assertEqual(len(detect_multiple_account_failures(inside_299)), 1)
        self.assertEqual(len(detect_multiple_account_failures(at_300)), 1)
        self.assertEqual(detect_multiple_account_failures(outside_301), [])

    def test_one_alert_per_source_uses_earliest_tie_and_all_selected_window_ids(self):
        first_cluster = [
            timed_event(1, "fictional_user_01", 0),
            timed_event(2, "fictional_user_01", 1),
            timed_event(3, "fictional_user_02", 2),
            timed_event(4, "fictional_user_03", 3),
        ]
        later_tie = [
            timed_event(5, "fictional_user_01", 600),
            timed_event(6, "fictional_user_02", 601),
            timed_event(7, "fictional_user_03", 602),
        ]
        input_events = later_tie + first_cluster
        result = detect_multiple_account_failures(input_events)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["detection_timestamp"], "2026-01-15T09:00:03Z")
        self.assertEqual(result[0]["related_event_ids"], [item["event_id"] for item in first_cluster])
        self.assertEqual(result[0]["count"], 4)
        self.assertEqual(result[0]["distinct_account_count"], 3)
        self.assertEqual(result[0]["username"], "fictional_user_01")
        self.assertEqual(result[0]["severity"], "medium")
        self.assertEqual(result, detect_multiple_account_failures(input_events))

    def test_configuration_rejects_invalid_values_and_minimum_below_three(self):
        for value in (0, -1, True, 2, 2.5, "3"):
            with self.subTest(minimum_accounts=value), self.assertRaises(ValueError):
                detect_multiple_account_failures([], minimum_accounts=value)
        for value in (0, -1, True, 1.5, "300"):
            with self.subTest(time_window_seconds=value), self.assertRaises(ValueError):
                detect_multiple_account_failures([], time_window_seconds=value)

    def test_invalid_non_simulated_duplicate_and_malformed_batches_reject(self):
        valid = [
            timed_event(1, "fictional_user_01", 0),
            timed_event(2, "fictional_user_02", 1),
            timed_event(3, "fictional_user_03", 2),
        ]
        for invalid in (
            [dict(valid[0], simulated=False), *valid[1:]],
            [dict(valid[0], event_type="unknown"), *valid[1:]],
            [valid[0], valid[1], dict(valid[2], event_id=valid[0]["event_id"])],
            [valid[0], None, valid[2]],
        ):
            with self.subTest(invalid=repr(invalid[1])[:20]), self.assertRaises(ValueError):
                detect_multiple_account_failures(invalid)


if __name__ == "__main__":
    unittest.main()
