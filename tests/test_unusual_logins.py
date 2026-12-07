"""AUTH-003 tests use fictional events and temporary SQLite databases only."""
import copy
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from app.dashboard_data import verified_simulated_alerts
from app.detections import detect_unusual_logins
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.storage import get_alerts, get_events, initialize_database, store_analysis
from app.rule_contract import format_auth003_description


def make_event(index, username="fictional_user_01", timestamp="2026-01-15T09:00:00Z",
               source="sim_src_01", kind="login_success"):
    return {"event_id": f"SIM-{index:032x}-0001", "username": username,
            "event_type": kind, "simulated_source_id": source,
            "timestamp": timestamp, "simulated": True}


class UnusualLoginTests(unittest.TestCase):
    def test_matching_baseline_is_quiet_and_outside_time_or_source_alerts(self):
        events = [make_event(1), make_event(2, timestamp="2026-01-15T18:00:00Z"),
                  make_event(3, source="sim_src_02")]
        alerts = detect_unusual_logins(events, FICTIONAL_LOGIN_BASELINES_V1)
        self.assertEqual([a["related_event_ids"] for a in alerts], [[events[2]["event_id"]], [events[1]["event_id"]]])
        self.assertEqual(alerts[0]["deviation_codes"], ["unapproved_simulated_source_id"])
        self.assertEqual(alerts[1]["deviation_codes"], ["outside_permitted_utc_hours"])

    def test_overnight_boundaries_full_day_and_combined_deviations(self):
        events = [
            make_event(1, "fictional_user_03", "2026-01-15T22:00:00Z", "sim_src_02"),
            make_event(2, "fictional_user_03", "2026-01-15T05:59:00Z", "sim_src_02"),
            make_event(3, "fictional_user_03", "2026-01-15T06:00:00Z", "sim_src_02"),
            make_event(4, "fictional_user_04", "2026-01-15T23:00:00Z", "sim_src_02"),
            make_event(5, "fictional_user_01", "2026-01-15T20:00:00Z", "sim_src_03"),
        ]
        alerts = detect_unusual_logins(events, FICTIONAL_LOGIN_BASELINES_V1)
        self.assertEqual([a["related_event_ids"][0] for a in alerts], [events[2]["event_id"], events[4]["event_id"]])
        self.assertEqual(alerts[1]["deviation_codes"], ["outside_permitted_utc_hours", "unapproved_simulated_source_id"])

    def test_invalid_baseline_shapes_ranges_and_cross_midnight_overlap_reject(self):
        mutations = []
        wrong_version = copy.deepcopy(FICTIONAL_LOGIN_BASELINES_V1); wrong_version["version"] = True; mutations.append(wrong_version)
        missing_account = copy.deepcopy(FICTIONAL_LOGIN_BASELINES_V1); del missing_account["accounts"]["fictional_user_05"]; mutations.append(missing_account)
        unknown_source = copy.deepcopy(FICTIONAL_LOGIN_BASELINES_V1); unknown_source["accounts"]["fictional_user_01"]["permitted_simulated_source_ids"] = ["real" ]; mutations.append(unknown_source)
        invalid_hour = copy.deepcopy(FICTIONAL_LOGIN_BASELINES_V1); invalid_hour["accounts"]["fictional_user_01"]["permitted_utc_hour_ranges"][0]["start_hour"] = True; mutations.append(invalid_hour)
        overlap = copy.deepcopy(FICTIONAL_LOGIN_BASELINES_V1)
        overlap["accounts"]["fictional_user_01"]["permitted_utc_hour_ranges"] = [
            {"start_hour": 22, "end_hour": 3}, {"start_hour": 2, "end_hour": 5}]
        mutations.append(overlap)
        for baseline in mutations:
            with self.subTest(baseline=mutations.index(baseline)), self.assertRaises(ValueError):
                detect_unusual_logins([], baseline)

    def test_entire_batch_validated_and_output_deterministic(self):
        a = make_event(1, timestamp="2026-01-15T20:00:00Z")
        b = make_event(2, timestamp="2026-01-15T19:00:00Z")
        self.assertEqual(detect_unusual_logins([a, b], FICTIONAL_LOGIN_BASELINES_V1),
                         detect_unusual_logins([b, a], FICTIONAL_LOGIN_BASELINES_V1))
        with self.assertRaises(ValueError):
            detect_unusual_logins([a, dict(b, simulated=False)], FICTIONAL_LOGIN_BASELINES_V1)
        self.assertEqual(detect_unusual_logins([make_event(3, kind="login_failed")], FICTIONAL_LOGIN_BASELINES_V1), [])

    def test_alert_persists_and_dashboard_verifies_rule_contributor(self):
        temp = Path(__file__).parent / f".test-db-{uuid4().hex}"
        temp.mkdir()
        path = temp / "auth003.db"
        try:
            event = make_event(9, timestamp="2026-01-15T20:00:00Z")
            alert = detect_unusual_logins([event], FICTIONAL_LOGIN_BASELINES_V1)[0]
            initialize_database(path)
            store_analysis([event], [alert], path)
            stored_events, stored_alerts = get_events(path), get_alerts(path)
            eligible, excluded = verified_simulated_alerts(stored_alerts, stored_events)
            self.assertEqual(excluded, 0)
            self.assertEqual(len(eligible), 1)
            self.assertEqual(eligible[0]["rule_id"], "AUTH-003")
            self.assertEqual(eligible[0]["count"], 1)
            self.assertEqual(eligible[0]["baseline_version"], 1)
            self.assertEqual(eligible[0]["observed_source_id"], "sim_src_01")
            self.assertEqual(eligible[0]["deviation_codes"], ["outside_permitted_utc_hours"])
            self.assertIn("outside simulated baseline", stored_alerts[0]["description"])
            self.assertIn("AUTH003_META:v1|baseline=1|count=1|source=sim_src_01|deviations=outside_permitted_utc_hours",
                          stored_alerts[0]["description"])
            invalid_event = make_event(10, kind="login_failed")
            invalid_alert = dict(alert, alert_id="AUTH003-WRONG-TYPE",
                                 related_event_ids=[invalid_event["event_id"]])
            with self.assertRaises(ValueError):
                store_analysis([invalid_event], [invalid_alert], path)
            dashboard_rejected, excluded = verified_simulated_alerts(
                [dict(alert, alert_id="AUTH003-DASHBOARD-WRONG-TYPE",
                      related_event_ids=[invalid_event["event_id"]])], [invalid_event])
            self.assertEqual(dashboard_rejected, [])
            self.assertEqual(excluded, 1)
        finally:
            for item in temp.iterdir(): item.unlink()
            temp.rmdir()

    def test_storage_rejects_malformed_auth003_metadata_and_relationships(self):
        temp = Path(__file__).parent / f".test-db-{uuid4().hex}"
        temp.mkdir()
        path = temp / "auth003-invalid.db"
        try:
            initialize_database(path)
            base_event = make_event(20, timestamp="2026-01-15T20:00:00Z")
            base_alert = detect_unusual_logins([base_event], FICTIONAL_LOGIN_BASELINES_V1)[0]
            mutations = []
            item = copy.deepcopy(base_alert); item.pop("count"); mutations.append(item)
            item = copy.deepcopy(base_alert); item["count"] = 2; mutations.append(item)
            item = copy.deepcopy(base_alert); item["severity"] = "medium"; mutations.append(item)
            item = copy.deepcopy(base_alert); item["detection_timestamp"] = "2026-01-15T20:00:01Z"; mutations.append(item)
            item = copy.deepcopy(base_alert); item["observed_source_id"] = "sim_src_02"; mutations.append(item)
            item = copy.deepcopy(base_alert); item.pop("baseline_version"); mutations.append(item)
            item = copy.deepcopy(base_alert); item["baseline_version"] = 2; mutations.append(item)
            item = copy.deepcopy(base_alert); item.pop("deviation_codes"); mutations.append(item)
            item = copy.deepcopy(base_alert); item["deviation_codes"] = ["unknown_code"]; mutations.append(item)
            item = copy.deepcopy(base_alert); item["deviation_codes"] *= 2; mutations.append(item)
            item = copy.deepcopy(base_alert); item["deviation_codes"] = "outside_permitted_utc_hours"; mutations.append(item)
            item = copy.deepcopy(base_alert); item["description"] = "outside simulated baseline"; mutations.append(item)
            for index, invalid_alert in enumerate(mutations, 30):
                invalid_event = make_event(index, timestamp="2026-01-15T20:00:00Z")
                invalid_alert["alert_id"] = f"AUTH003-invalid-{index}"
                invalid_alert["related_event_ids"] = [invalid_event["event_id"]]
                with self.subTest(index=index), self.assertRaises(ValueError):
                    store_analysis([invalid_event], [invalid_alert], path)
                self.assertEqual(get_events(path), [])

            event = make_event(60, timestamp="2026-01-15T20:00:00Z")
            extra = make_event(61, timestamp="2026-01-15T20:00:00Z")
            multiple = copy.deepcopy(base_alert)
            multiple["alert_id"] = "AUTH003-multiple"
            multiple["related_event_ids"] = [event["event_id"], extra["event_id"]]
            with self.assertRaises(ValueError):
                store_analysis([event, extra], [multiple], path)
            wrong_type = make_event(62, kind="login_failed")
            bad_relationship = copy.deepcopy(base_alert)
            bad_relationship["alert_id"] = "AUTH003-invalid-event-type"
            bad_relationship["related_event_ids"] = [wrong_type["event_id"]]
            with self.assertRaises(ValueError):
                store_analysis([wrong_type], [bad_relationship], path)
            wrong_source_event = make_event(63, timestamp="2026-01-15T20:00:00Z")
            wrong_source_alert = copy.deepcopy(base_alert)
            wrong_source_alert.update(
                alert_id="AUTH003-source-event-mismatch",
                related_event_ids=[wrong_source_event["event_id"]],
                observed_source_id="sim_src_02",
                description=format_auth003_description("sim_src_02", ["outside_permitted_utc_hours"]),
                message=format_auth003_description("sim_src_02", ["outside_permitted_utc_hours"]),
            )
            with self.assertRaises(ValueError):
                store_analysis([wrong_source_event], [wrong_source_alert], path)
            self.assertEqual(get_events(path), [])
        finally:
            for item in temp.iterdir(): item.unlink()
            temp.rmdir()

    def test_dashboard_independently_rejects_malformed_auth003_metadata(self):
        event = make_event(70, timestamp="2026-01-15T20:00:00Z")
        valid = detect_unusual_logins([event], FICTIONAL_LOGIN_BASELINES_V1)[0]
        variants = []
        item = copy.deepcopy(valid); item["count"] = 2; variants.append(item)
        item = copy.deepcopy(valid); item["severity"] = "high"; variants.append(item)
        item = copy.deepcopy(valid); item["detection_timestamp"] = "2026-01-15T20:00:01Z"; variants.append(item)
        item = copy.deepcopy(valid); item["observed_source_id"] = "sim_src_02"; variants.append(item)
        item = copy.deepcopy(valid); item["baseline_version"] = 2; variants.append(item)
        item = copy.deepcopy(valid); item["deviation_codes"] = ["unknown_code"]; variants.append(item)
        item = copy.deepcopy(valid); item["deviation_codes"] *= 2; variants.append(item)
        item = copy.deepcopy(valid); item["deviation_codes"] = "bad"; variants.append(item)
        item = copy.deepcopy(valid); item["related_event_ids"] = []; variants.append(item)
        item = copy.deepcopy(valid); item["related_event_ids"] *= 2; variants.append(item)
        for index, alert in enumerate(variants):
            alert["alert_id"] = f"dashboard-invalid-{index}"
            with self.subTest(index=index):
                accepted, excluded = verified_simulated_alerts([alert], [event])
                self.assertEqual(accepted, [])
                self.assertEqual(excluded, 1)

        wrong_type_event = make_event(71, kind="login_failed")
        wrong_type_alert = dict(valid, alert_id="dashboard-wrong-event-type",
                                related_event_ids=[wrong_type_event["event_id"]])
        accepted, excluded = verified_simulated_alerts([wrong_type_alert], [wrong_type_event])
        self.assertEqual(accepted, [])
        self.assertEqual(excluded, 1)

        second_event = make_event(72, timestamp="2026-01-15T20:00:00Z")
        multiple_alert = dict(valid, alert_id="dashboard-multiple-events",
                              related_event_ids=[event["event_id"], second_event["event_id"]])
        accepted, excluded = verified_simulated_alerts([multiple_alert], [event, second_event])
        self.assertEqual(accepted, [])
        self.assertEqual(excluded, 1)

        missing_version = format_auth003_description("sim_src_01", ["outside_permitted_utc_hours"])
        missing_version = missing_version.replace("baseline=1|", "")
        invalid_description = dict(valid, alert_id="missing-version", description=missing_version)
        accepted, excluded = verified_simulated_alerts([invalid_description], [event])
        self.assertEqual(accepted, [])
        self.assertEqual(excluded, 1)

        missing_count = dict(valid, alert_id="missing-count-description",
                             description=valid["description"].replace("count=1|", ""))
        accepted, excluded = verified_simulated_alerts([missing_count], [event])
        self.assertEqual(accepted, [])
        self.assertEqual(excluded, 1)

        unknown_code_description = dict(
            valid, alert_id="unknown-deviation-description",
            description=valid["description"].replace(
                "outside_permitted_utc_hours", "unrecognized_deviation"))
        accepted, excluded = verified_simulated_alerts([unknown_code_description], [event])
        self.assertEqual(accepted, [])
        self.assertEqual(excluded, 1)

    def test_recognized_deviation_substitution_is_acknowledged_not_tamper_resistance(self):
        """Documents that valid metadata substitution is accepted, not authenticated."""
        temp = Path(__file__).parent / f".test-db-{uuid4().hex}"
        temp.mkdir()
        path = temp / "auth003-substitution.db"
        try:
            event = make_event(80, timestamp="2026-01-15T20:00:00Z", source="sim_src_01")
            alert = detect_unusual_logins([event], FICTIONAL_LOGIN_BASELINES_V1)[0]
            self.assertEqual(alert["deviation_codes"], ["outside_permitted_utc_hours"])

            # This code is recognized and the envelope remains internally consistent,
            # but sim_src_01 is permitted for fictional_user_01 in the example baseline.
            # The downstream checks accept it; this documents a known limitation and
            # provides no evidence of tamper resistance or an authentic deviation.
            alert["deviation_codes"] = ["unapproved_simulated_source_id"]
            alert["description"] = format_auth003_description(
                "sim_src_01", alert["deviation_codes"]
            )
            alert["message"] = alert["description"]

            initialize_database(path)
            store_analysis([event], [alert], path)
            stored_events, stored_alerts = get_events(path), get_alerts(path)
            verified, excluded = verified_simulated_alerts(stored_alerts, stored_events)
            self.assertEqual(excluded, 0)
            self.assertEqual(len(verified), 1)
            self.assertEqual(verified[0]["deviation_codes"], ["unapproved_simulated_source_id"])
        finally:
            for item in temp.iterdir():
                item.unlink()
            temp.rmdir()


if __name__ == "__main__":
    unittest.main()
