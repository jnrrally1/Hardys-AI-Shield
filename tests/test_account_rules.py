"""ACCOUNT rule tests use fictional events and temporary SQLite databases only."""

import copy
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from app.dashboard_data import verified_simulated_alerts
from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
)
from app.rule_contract import format_account_rule_description
from app.rule_contract import parse_account_rule_description
from app.storage import (
    StorageError, get_alerts, get_events, initialize_database, insert_events,
    insert_alerts, store_analysis,
)


BASE = datetime(2026, 3, 1, tzinfo=timezone.utc)


def sim_event(index, kind, second, username="fictional_user_01", source="sim_src_01"):
    timestamp = (BASE + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "event_id": f"SIM-{index:032x}-0001", "username": username,
        "event_type": kind, "simulated_source_id": source,
        "timestamp": timestamp, "simulated": True,
    }


def temp_database(test_case):
    folder = Path(__file__).parent / f".test-db-{uuid4().hex}"
    folder.mkdir()
    path = folder / "accounts.db"
    def cleanup():
        for item in folder.iterdir():
            item.unlink()
        folder.rmdir()
    test_case.addCleanup(cleanup)
    initialize_database(path)
    return path


class AccountDetectionTests(unittest.TestCase):
    def test_earliest_utc_timestamps_are_deterministic_for_all_account_detectors(self):
        mfa = [sim_event(900+i, "mfa_failed", i) for i in range(3)]
        resets = [sim_event(910+i, "password_reset_requested", i) for i in range(3)]
        failures = [sim_event(920, "login_failed", 0), sim_event(921, "mfa_failed", 1),
                    sim_event(922, "login_failed", 2)]
        lock = sim_event(923, "account_locked", 3)
        for rows in (mfa, resets, failures, [lock]):
            for second, row in enumerate(rows):
                row["timestamp"] = f"0001-01-01T00:00:{second:02d}Z"
        lock["timestamp"] = "0001-01-01T00:00:03Z"

        cases = (
            (mfa, detect_repeated_mfa_failures),
            (resets, detect_repeated_password_reset_requests),
            (failures + [lock], detect_account_lock_after_auth_failures),
        )
        for rows, detector in cases:
            with self.subTest(detector=detector.__name__):
                result = detector(rows)
                self.assertEqual(len(result), 1)
                self.assertEqual(detector(list(reversed(rows))), result)
                self.assertEqual(result[0]["detection_timestamp"], rows[-1]["timestamp"])

    def test_earliest_timestamp_account_alerts_persist_and_verify(self):
        cases = (
            ([sim_event(930+i, "mfa_failed", i) for i in range(3)], detect_repeated_mfa_failures),
            ([sim_event(940+i, "password_reset_requested", i) for i in range(3)],
             detect_repeated_password_reset_requests),
            ([sim_event(950, "login_failed", 0), sim_event(951, "mfa_failed", 1),
              sim_event(952, "login_failed", 2), sim_event(953, "account_locked", 3)],
             detect_account_lock_after_auth_failures),
        )
        for rows, detector in cases:
            for second, row in enumerate(rows):
                row["timestamp"] = f"0001-01-01T00:00:{second:02d}Z"
            path = temp_database(self)
            alert = detector(rows)[0]
            with self.subTest(rule=alert["rule_id"]):
                store_analysis(rows, [alert], path)
                verified, excluded = verified_simulated_alerts(get_alerts(path), get_events(path))
                self.assertEqual(excluded, 0)
                self.assertEqual(len(verified), 1)

    def test_earliest_lower_boundary_clamps_without_changing_normal_windows(self):
        earliest = [sim_event(960, "mfa_failed", 0), sim_event(961, "mfa_failed", 1)]
        earliest[0]["timestamp"] = "0001-01-01T00:00:00Z"
        earliest[1]["timestamp"] = "0001-01-01T00:00:01Z"
        result = detect_repeated_mfa_failures(earliest, threshold=2, time_window_seconds=1)
        self.assertEqual(result[0]["related_event_ids"], [row["event_id"] for row in earliest])

        normal = [sim_event(962, "mfa_failed", 0), sim_event(963, "mfa_failed", 2)]
        self.assertEqual(detect_repeated_mfa_failures(normal, threshold=2, time_window_seconds=1), [])

    def test_account_numeric_minimum_and_maximum_boundaries(self):
        detectors = (
            (detect_repeated_mfa_failures, "threshold"),
            (detect_repeated_password_reset_requests, "threshold"),
            (detect_account_lock_after_auth_failures, "minimum_failures"),
        )
        for detector, threshold_name in detectors:
            with self.subTest(detector=detector.__name__, boundary="minimum"):
                detector([], **{threshold_name: 2, "time_window_seconds": 1})
            with self.subTest(detector=detector.__name__, boundary="maximum"):
                detector([], **{threshold_name: 100, "time_window_seconds": 86_400})
            for value in (True, 1.5, "3", 0, -1, 101, 10**5000):
                with self.subTest(detector=detector.__name__, threshold=value if value != 10**5000 else "very long"):
                    with self.assertRaises(ValueError):
                        detector([], **{threshold_name: value})
            for value in (False, 1.5, "300", 0, -1, 86_401, 10**5000):
                with self.subTest(detector=detector.__name__, window=value if value != 10**5000 else "very long"):
                    with self.assertRaises(ValueError):
                        detector([], time_window_seconds=value)

    def test_account_metadata_parser_bounds_and_long_numeric_text(self):
        valid = "Repeated fictional MFA failures; ACCOUNT001_META:v1|threshold=100|window=86400|count=100"
        parsed = parse_account_rule_description("ACCOUNT-001", valid)
        self.assertEqual(parsed["threshold"], 100)
        self.assertEqual(parsed["time_window_seconds"], 86_400)
        for invalid in (
            valid.replace("threshold=100", "threshold=101"),
            valid.replace("window=86400", "window=86401"),
            valid.replace("threshold=100", "threshold=" + "9" * 5000),
            valid.replace("window=86400", "window=" + "9" * 5000),
            valid.replace("count=100", "count=" + "9" * 5000),
        ):
            with self.subTest(length=len(invalid)):
                self.assertIsNone(parse_account_rule_description("ACCOUNT-001", invalid))

    def test_account_001_threshold_grouping_sources_and_determinism(self):
        events = [
            sim_event(1, "mfa_failed", 0, source="sim_src_01"),
            sim_event(2, "mfa_failed", 300, source="sim_src_02"),
            sim_event(3, "mfa_failed", 600, source="sim_src_03"),
            sim_event(4, "mfa_failed", 601, username="fictional_user_02"),
            sim_event(5, "login_failed", 602),
        ]
        result = detect_repeated_mfa_failures(events)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["rule_id"], "ACCOUNT-001")
        self.assertEqual(result[0]["severity"], "medium")
        self.assertEqual(result[0]["related_event_ids"], [item["event_id"] for item in events[:3]])
        self.assertEqual(detect_repeated_mfa_failures(list(reversed(events))), result)
        self.assertEqual(detect_repeated_mfa_failures(events[:2]), [])

    def test_account_002_threshold_window_and_one_alert_per_username(self):
        events = [
            sim_event(10, "password_reset_requested", 0),
            sim_event(11, "password_reset_requested", 1800),
            sim_event(12, "password_reset_requested", 3600),
            sim_event(13, "password_reset_requested", 3601, username="fictional_user_02"),
            sim_event(14, "password_reset_requested", 7200, username="fictional_user_02"),
            sim_event(15, "password_reset_requested", 10801, username="fictional_user_02"),
        ]
        result = detect_repeated_password_reset_requests(events)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["rule_id"], "ACCOUNT-002")
        self.assertEqual(result[0]["username"], "fictional_user_01")
        self.assertEqual(result[0]["severity"], "low")
        self.assertEqual(result[0]["related_event_ids"], [item["event_id"] for item in events[:3]])
        self.assertEqual(detect_repeated_password_reset_requests(events[:2]), [])

    def test_repeated_rule_selects_largest_window_then_earliest_endpoint(self):
        events = [sim_event(i, "mfa_failed", second) for i, second in enumerate(
            (0, 1, 2, 100, 101, 102), 20
        )]
        alert = detect_repeated_mfa_failures(events, threshold=3, time_window_seconds=10)[0]
        self.assertEqual(alert["related_event_ids"], [item["event_id"] for item in events[:3]])
        self.assertEqual(alert["detection_timestamp"], events[2]["timestamp"])

    def test_invalid_configuration_and_entire_batch_rejected(self):
        detectors = (
            detect_repeated_mfa_failures,
            detect_repeated_password_reset_requests,
        )
        for detector in detectors:
            for value in (True, 1, 0, -2, 2.5, "3"):
                with self.subTest(detector=detector.__name__, value=value), self.assertRaises(ValueError):
                    detector([], threshold=value)
            for value in (False, 0, -1, 10.5, "600"):
                with self.subTest(detector=detector.__name__, window=value), self.assertRaises(ValueError):
                    detector([], time_window_seconds=value)
        for value in (True, 1, 0, -1, 2.5, "3"):
            with self.subTest(minimum=value), self.assertRaises(ValueError):
                detect_account_lock_after_auth_failures([], minimum_failures=value)
        for value in (True, 0, -1, 2.5, "300"):
            with self.subTest(lock_window=value), self.assertRaises(ValueError):
                detect_account_lock_after_auth_failures([], time_window_seconds=value)

        valid = [sim_event(30, "mfa_failed", 0), sim_event(31, "mfa_failed", 1),
                 sim_event(32, "mfa_failed", 2)]
        malformed_batches = (
            [*valid, dict(sim_event(33, "mfa_failed", 3), simulated=False)],
            [*valid, dict(sim_event(33, "mfa_failed", 3), event_type="unknown")],
            [valid[0], valid[1], dict(valid[2], event_id=valid[0]["event_id"])],
            [*valid, None],
        )
        for detector in (*detectors, detect_account_lock_after_auth_failures):
            for batch in malformed_batches:
                with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                    detector(batch)

    def test_account_003_preceding_window_mixed_sources_and_one_per_lock(self):
        events = [
            sim_event(40, "login_failed", 0, source="sim_src_01"),
            sim_event(41, "mfa_failed", 100, source="sim_src_02"),
            sim_event(42, "login_failed", 299, source="sim_src_03"),
            sim_event(43, "account_locked", 300),
            sim_event(47, "account_locked", 300),
            sim_event(44, "login_failed", 300),  # Same second is not preceding.
            sim_event(45, "mfa_failed", 301),
            sim_event(46, "account_locked", 302),
        ]
        result = detect_account_lock_after_auth_failures(events)
        self.assertEqual(len(result), 3)
        self.assertEqual(result[0]["rule_id"], "ACCOUNT-003")
        self.assertEqual(result[0]["severity"], "medium")
        self.assertEqual(result[0]["related_event_ids"], [
            events[0]["event_id"], events[1]["event_id"], events[2]["event_id"], events[3]["event_id"]
        ])
        self.assertEqual(result[0]["failure_count"], 3)
        self.assertEqual(result[0]["count"], 4)
        self.assertEqual(result[0]["detection_timestamp"], events[3]["timestamp"])
        self.assertEqual(result[1]["related_event_ids"][-1], events[4]["event_id"])
        self.assertEqual(result[2]["related_event_ids"], [
            events[1]["event_id"], events[2]["event_id"], events[5]["event_id"],
            events[6]["event_id"], events[7]["event_id"]
        ])
        self.assertIn("recorded later than", result[0]["description"])
        self.assertNotIn("caused", result[0]["description"])

    def test_account_003_requires_same_account_three_strictly_prior_failures(self):
        cases = [
            [sim_event(50, "login_failed", 0), sim_event(51, "mfa_failed", 1), sim_event(52, "account_locked", 2)],
            [sim_event(53, "login_failed", 0), sim_event(54, "mfa_failed", 1),
             sim_event(55, "login_failed", 2, username="fictional_user_02"), sim_event(56, "account_locked", 3)],
            [sim_event(57, "login_failed", 0), sim_event(58, "mfa_failed", 1),
             sim_event(59, "account_locked", 2), sim_event(60, "login_failed", 3)],
            [sim_event(61, "login_failed", 0), sim_event(62, "mfa_failed", 1),
             sim_event(63, "login_failed", 2), sim_event(64, "account_locked", 303)],
        ]
        for events in cases:
            with self.subTest(ids=[item["event_id"] for item in events]):
                self.assertEqual(detect_account_lock_after_auth_failures(events), [])

    def test_all_account_rules_persist_and_dashboard_verify(self):
        path = temp_database(self)
        scenarios = [
            ([sim_event(70, "mfa_failed", 0), sim_event(71, "mfa_failed", 300),
              sim_event(72, "mfa_failed", 600)], detect_repeated_mfa_failures),
            ([sim_event(80, "password_reset_requested", 0),
              sim_event(81, "password_reset_requested", 1800),
              sim_event(82, "password_reset_requested", 3600)], detect_repeated_password_reset_requests),
            ([sim_event(90, "login_failed", 0, source="sim_src_01"),
              sim_event(91, "mfa_failed", 100, source="sim_src_02"),
              sim_event(92, "login_failed", 299, source="sim_src_03"),
              sim_event(93, "account_locked", 300)],
             detect_account_lock_after_auth_failures),
        ]
        for events, detector in scenarios:
            alerts = detector(events)
            store_analysis(events, alerts, path)
        verified, excluded = verified_simulated_alerts(get_alerts(path), get_events(path))
        self.assertEqual(excluded, 0)
        self.assertEqual({alert["rule_id"] for alert in verified},
                         {"ACCOUNT-001", "ACCOUNT-002", "ACCOUNT-003"})
        self.assertEqual(len(get_alerts(path)), 3)

    def test_storage_rejects_malformed_metadata_and_rolls_back_batches(self):
        path = temp_database(self)
        events = [sim_event(100+i, "mfa_failed", i) for i in range(3)]
        valid = detect_repeated_mfa_failures(events)[0]
        variants = []
        missing = copy.deepcopy(valid); missing["description"] = "Repeated fictional MFA failures"; variants.append(missing)
        duplicate = copy.deepcopy(valid); duplicate["description"] += "|count=3"; variants.append(duplicate)
        unknown = copy.deepcopy(valid); unknown["description"] = unknown["description"].replace("ACCOUNT001_META", "UNKNOWN_META"); variants.append(unknown)
        mismatch_count = copy.deepcopy(valid); mismatch_count["count"] = 4; variants.append(mismatch_count)
        wrong_severity = copy.deepcopy(valid); wrong_severity["severity"] = "low"; variants.append(wrong_severity)
        shifted = copy.deepcopy(valid); shifted["detection_timestamp"] = (BASE + timedelta(seconds=4)).strftime("%Y-%m-%dT%H:%M:%SZ"); variants.append(shifted)
        wrong_rule_type = copy.deepcopy(valid); wrong_rule_type["related_event_ids"] = [sim_event(103, "login_failed", 0)["event_id"]]; variants.append(wrong_rule_type)
        for i, alert in enumerate(variants):
            alert["alert_id"] = f"ACCOUNT001-invalid-{i}"
            with self.subTest(index=i), self.assertRaises((ValueError, StorageError)):
                store_analysis(events, [alert], path)
            self.assertEqual(get_events(path), [])

        # The alert metadata is valid, but a contributor with another type makes
        # the transaction fail after events begin inserting; the batch rolls back.
        bad_batch = list(events)
        bad_batch[-1] = dict(bad_batch[-1], event_type="login_failed")
        valid_alert = detect_repeated_mfa_failures(events)[0]
        with self.assertRaises(ValueError):
            store_analysis(bad_batch, [valid_alert], path)
        self.assertEqual(get_events(path), [])
        self.assertEqual(get_alerts(path), [])

        reset_events = [sim_event(104+i, "password_reset_requested", i) for i in range(3)]
        reset_alert = detect_repeated_password_reset_requests(reset_events)[0]
        for index, mutate in enumerate((
            lambda alert: alert.update(severity="medium"),
            lambda alert: alert.update(count=2),
            lambda alert: alert.update(description="malformed metadata"),
        )):
            invalid = copy.deepcopy(reset_alert)
            invalid["alert_id"] = f"ACCOUNT002-invalid-{index}"
            mutate(invalid)
            with self.subTest(reset_index=index), self.assertRaises(ValueError):
                store_analysis(reset_events, [invalid], path)
            self.assertEqual(get_events(path), [])

    def test_account_003_storage_and_dashboard_reject_wrong_order_or_metadata(self):
        path = temp_database(self)
        events = [sim_event(110, "login_failed", 0), sim_event(111, "mfa_failed", 1),
                  sim_event(112, "login_failed", 2), sim_event(113, "account_locked", 3)]
        alert = detect_account_lock_after_auth_failures(events)[0]
        store_analysis(events, [alert], path)
        stored = get_alerts(path)
        linked_events = get_events(path)
        verified, excluded = verified_simulated_alerts(stored, linked_events)
        self.assertEqual(excluded, 0)
        self.assertEqual(len(verified), 1)

        bad_metadata = dict(stored[0], description=stored[0]["description"].replace("failure_count=3", "failure_count=2"))
        dashboard_result, excluded = verified_simulated_alerts([bad_metadata], linked_events)
        self.assertEqual(dashboard_result, [])
        self.assertEqual(excluded, 1)

        malformed_write = dict(alert, alert_id="ACCOUNT003-wrong-lock", lock_event_id=events[0]["event_id"])
        malformed_write["description"] = format_account_rule_description(
            "ACCOUNT-003", 3, 300, 4, failure_count=3, lock_event_id=events[0]["event_id"]
        )
        malformed_write["message"] = malformed_write["description"]
        with self.assertRaises(ValueError):
            insert_alerts([malformed_write], path)

    def test_storage_rejects_failure_at_lock_time_as_not_preceding(self):
        path = temp_database(self)
        events = [sim_event(120, "login_failed", 0), sim_event(121, "mfa_failed", 1),
                  sim_event(122, "login_failed", 3), sim_event(123, "account_locked", 3)]
        insert_events(events, path)
        alert = {
            "alert_id": "ACCOUNT003-equal-time-failure",
            "rule_id": "ACCOUNT-003", "username": "fictional_user_01",
            "severity": "medium", "minimum_failures": 3, "failure_count": 3,
            "lock_event_id": events[-1]["event_id"], "count": 4,
            "time_window_seconds": 300,
            "detection_timestamp": events[-1]["timestamp"],
            "related_event_ids": [item["event_id"] for item in events],
        }
        alert["description"] = format_account_rule_description(
            "ACCOUNT-003", 3, 300, 4, failure_count=3, lock_event_id=events[-1]["event_id"]
        )
        alert["message"] = alert["description"]
        with self.assertRaises(ValueError):
            insert_alerts([alert], path)
        self.assertEqual(get_alerts(path), [])

    def test_dashboard_independently_rejects_account_rule_metadata_and_relationships(self):
        rule_scenarios = [
            ([sim_event(130+i, "mfa_failed", i) for i in range(3)], detect_repeated_mfa_failures),
            ([sim_event(140+i, "password_reset_requested", i) for i in range(3)],
             detect_repeated_password_reset_requests),
            ([sim_event(150, "login_failed", 0), sim_event(151, "mfa_failed", 1),
              sim_event(152, "login_failed", 2), sim_event(153, "account_locked", 3)],
             detect_account_lock_after_auth_failures),
        ]
        for events, detector in rule_scenarios:
            alert = detector(events)[0]
            bad_variants = []
            bad = copy.deepcopy(alert); bad["description"] = "unknown or malformed envelope"; bad_variants.append(bad)
            bad = copy.deepcopy(alert); bad["severity"] = "critical"; bad_variants.append(bad)
            bad = copy.deepcopy(alert); bad["count"] += 1; bad_variants.append(bad)
            bad = copy.deepcopy(alert); bad["detection_timestamp"] = (BASE + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ"); bad_variants.append(bad)
            bad = copy.deepcopy(alert); bad["related_event_ids"] = [sim_event(199, "login_success", 0)["event_id"]]; bad_variants.append(bad)
            for invalid in bad_variants:
                verified, excluded = verified_simulated_alerts([invalid], events)
                with self.subTest(rule=alert["rule_id"], invalid_description=invalid["description"]):
                    self.assertEqual(verified, [])
                    self.assertEqual(excluded, 1)

        # The dashboard independently checks the inclusive lower edge of a
        # repeated-event window and strict-before-lock semantics for ACCOUNT-003.
        repeated_events = [sim_event(160+i, "mfa_failed", i) for i in range(3)]
        repeated_alert = detect_repeated_mfa_failures(repeated_events)[0]
        aged_events = copy.deepcopy(repeated_events)
        aged_events[0]["timestamp"] = (BASE - timedelta(seconds=599)).strftime("%Y-%m-%dT%H:%M:%SZ")
        verified, excluded = verified_simulated_alerts([repeated_alert], aged_events)
        self.assertEqual(verified, [])
        self.assertEqual(excluded, 1)

        lock_events = [sim_event(170, "login_failed", 0), sim_event(171, "mfa_failed", 1),
                       sim_event(172, "login_failed", 3), sim_event(173, "account_locked", 3)]
        lock = lock_events[-1]
        equal_time_alert = {
            "alert_id": "ACCOUNT003-dashboard-equal-time",
            "rule_id": "ACCOUNT-003", "username": "fictional_user_01",
            "severity": "medium", "detection_timestamp": lock["timestamp"],
            "related_event_ids": [item["event_id"] for item in lock_events],
            "description": format_account_rule_description(
                "ACCOUNT-003", 3, 300, 4, failure_count=3, lock_event_id=lock["event_id"]
            ),
        }
        verified, excluded = verified_simulated_alerts([equal_time_alert], lock_events)
        self.assertEqual(verified, [])
        self.assertEqual(excluded, 1)

    def test_storage_and_dashboard_reject_out_of_range_and_long_account_metadata(self):
        path = temp_database(self)
        events = [sim_event(210+i, "mfa_failed", i) for i in range(3)]
        valid = detect_repeated_mfa_failures(events)[0]
        invalid_descriptions = (
            valid["description"].replace("threshold=3", "threshold=101"),
            valid["description"].replace("window=600", "window=86401"),
            valid["description"].replace("threshold=3", "threshold=" + "9" * 5000),
            valid["description"].replace("window=600", "window=" + "9" * 5000),
            valid["description"].replace("count=3", "count=" + "9" * 5000),
        )
        for index, description in enumerate(invalid_descriptions):
            bad = copy.deepcopy(valid)
            bad["alert_id"] = f"ACCOUNT001-boundary-{index}"
            bad["description"] = description
            bad["message"] = description
            with self.subTest(index=index), self.assertRaises(ValueError):
                store_analysis(events, [bad], path)
            self.assertEqual(get_events(path), [])
            self.assertEqual(get_alerts(path), [])
            verified, excluded = verified_simulated_alerts([bad], events)
            self.assertEqual(verified, [])
            self.assertEqual(excluded, 1)

    def test_account_rules_accept_maximum_detector_values_and_persist_safely(self):
        events = [sim_event(300+i, "mfa_failed", i) for i in range(100)]
        alert = detect_repeated_mfa_failures(
            events, threshold=100, time_window_seconds=86_400
        )[0]
        self.assertEqual(alert["count"], 100)
        path = temp_database(self)
        store_analysis(events, [alert], path)
        verified, excluded = verified_simulated_alerts(get_alerts(path), get_events(path))
        self.assertEqual(excluded, 0)
        self.assertEqual(len(verified), 1)

    def test_storage_and_dashboard_apply_numeric_bounds_to_all_account_rules(self):
        scenarios = (
            ([sim_event(410+i, "password_reset_requested", i) for i in range(3)],
             detect_repeated_password_reset_requests),
            ([sim_event(420, "login_failed", 0), sim_event(421, "mfa_failed", 1),
              sim_event(422, "login_failed", 2), sim_event(423, "account_locked", 3)],
             detect_account_lock_after_auth_failures),
        )
        for events, detector in scenarios:
            alert = detector(events)[0]
            threshold_key = "minimum_failures" if alert["rule_id"] == "ACCOUNT-003" else "threshold"
            threshold_text = f"threshold={alert[threshold_key]}"
            window_text = f"window={alert['time_window_seconds']}"
            for field, invalid_value in ((threshold_text, "threshold=101"),
                                         (window_text, f"window={alert['time_window_seconds'] + 1}"),
                                         (threshold_text, "threshold=" + "9" * 5000)):
                bad = copy.deepcopy(alert)
                bad["description"] = bad["description"].replace(field, invalid_value)
                bad["message"] = bad["description"]
                path = temp_database(self)
                with self.subTest(rule=alert["rule_id"], field=field), self.assertRaises(ValueError):
                    store_analysis(events, [bad], path)
                self.assertEqual(get_events(path), [])
                self.assertEqual(get_alerts(path), [])
                verified, excluded = verified_simulated_alerts([bad], events)
                self.assertEqual(verified, [])
                self.assertEqual(excluded, 1)

if __name__ == "__main__":
    unittest.main()
