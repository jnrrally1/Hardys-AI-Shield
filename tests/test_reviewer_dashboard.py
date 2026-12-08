"""Focused tests for reviewer-facing rule explanations and evaluation views."""

import copy
import inspect
import unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_multiple_account_failures,
    detect_repeated_failed_logins,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
    detect_unusual_logins,
)
from app.evaluation import run_all_detectors, run_evaluation
from app.evaluation_dashboard import evaluation_view_data, run_fixed_evaluation
from app.evaluation_scenarios import RULE_IDS, VALID_SCENARIOS
from app.rule_explanations import (
    RULE_CATALOGUE,
    build_alert_explanation,
    build_alert_explanations,
)
from app.storage import get_alerts, get_events, initialize_database, store_analysis


class RuleExplanationTests(unittest.TestCase):
    def test_catalogue_covers_every_rule_and_matches_detector_defaults(self):
        self.assertEqual(set(RULE_CATALOGUE), set(RULE_IDS))
        detectors = {
            "AUTH-001": detect_repeated_failed_logins,
            "AUTH-002": detect_multiple_account_failures,
            "AUTH-003": detect_unusual_logins,
            "ACCOUNT-001": detect_repeated_mfa_failures,
            "ACCOUNT-002": detect_repeated_password_reset_requests,
            "ACCOUNT-003": detect_account_lock_after_auth_failures,
        }
        self.assertEqual(inspect.signature(detectors["AUTH-001"]).parameters["threshold"].default, 3)
        self.assertEqual(inspect.signature(detectors["AUTH-001"]).parameters["time_window_seconds"].default, 300)
        self.assertEqual(inspect.signature(detectors["AUTH-002"]).parameters["minimum_accounts"].default, 3)
        self.assertEqual(inspect.signature(detectors["AUTH-002"]).parameters["time_window_seconds"].default, 300)
        self.assertEqual(inspect.signature(detectors["ACCOUNT-001"]).parameters["threshold"].default, 3)
        self.assertEqual(inspect.signature(detectors["ACCOUNT-001"]).parameters["time_window_seconds"].default, 600)
        self.assertEqual(inspect.signature(detectors["ACCOUNT-002"]).parameters["threshold"].default, 3)
        self.assertEqual(inspect.signature(detectors["ACCOUNT-002"]).parameters["time_window_seconds"].default, 3600)
        self.assertEqual(inspect.signature(detectors["ACCOUNT-003"]).parameters["minimum_failures"].default, 3)
        self.assertEqual(inspect.signature(detectors["ACCOUNT-003"]).parameters["time_window_seconds"].default, 300)
        self.assertEqual(
            {key: value["severity"] for key, value in RULE_CATALOGUE.items()},
            {"AUTH-001": "medium", "AUTH-002": "medium", "AUTH-003": "low",
             "ACCOUNT-001": "medium", "ACCOUNT-002": "low", "ACCOUNT-003": "medium"},
        )
        for entry in RULE_CATALOGUE.values():
            for field in ("name", "detects", "event_types", "severity", "grouping", "meaning", "does_not_prove"):
                self.assertTrue(entry[field])

    def test_each_rule_explanation_replays_and_links_its_exact_events(self):
        for rule_id in RULE_IDS:
            with self.subTest(rule_id=rule_id):
                scenario = next(
                    item for item in VALID_SCENARIOS
                    if item["expected_alerts"][rule_id]
                )
                actual = run_all_detectors(copy.deepcopy(scenario["events"]))[rule_id]
                expected_ids = scenario["expected_alerts"][rule_id][0]["related_event_ids"]
                alert = next(item for item in actual if item["related_event_ids"] == expected_ids)
                explanation = build_alert_explanation(
                    alert, scenario["events"], original_batch_events=scenario["events"]
                )
                self.assertTrue(explanation["available"])
                self.assertEqual(explanation["rule_id"], rule_id)
                self.assertEqual(explanation["rule_name"], RULE_CATALOGUE[rule_id]["name"])
                self.assertTrue(explanation["qualification"])
                self.assertTrue(explanation["relationship"])
                self.assertTrue(explanation["interpretation_limit"])
                self.assertEqual(
                    [event["event_id"] for event in explanation["related_events"]], expected_ids
                )
                self.assertTrue(all(event["simulated"] is True for event in explanation["related_events"]))

    def test_invalid_relationship_does_not_receive_an_explanation(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-001"])
        alert = run_all_detectors(scenario["events"])["AUTH-001"][0]
        alert["related_event_ids"] = ["SIM-ffffffffffffffffffffffffffffffff-9999"]
        result = build_alert_explanation(
            alert, scenario["events"], original_batch_events=scenario["events"]
        )
        self.assertFalse(result["available"])
        self.assertEqual(result["status"], "invalid")

    def test_inconsistent_auth003_metadata_does_not_receive_an_explanation(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-003"])
        alert = run_all_detectors(scenario["events"])["AUTH-003"][0]
        # A recognized code can be structurally valid in schema v2, but a replay
        # against the current fictional baseline must not explain the mismatch.
        alert["deviation_codes"] = ["unapproved_simulated_source_id"]
        from app.rule_contract import format_auth003_description
        alert["description"] = format_auth003_description(
            alert["observed_source_id"], alert["deviation_codes"]
        )
        alert["message"] = alert["description"]
        result = build_alert_explanation(
            alert, scenario["events"], original_batch_events=scenario["events"]
        )
        self.assertFalse(result["available"])
        self.assertEqual(result["status"], "replay_mismatch")

    def test_explanation_round_trip_uses_only_temporary_persisted_records(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["ACCOUNT-001"])
        events = copy.deepcopy(scenario["events"])
        alerts = run_all_detectors(events)["ACCOUNT-001"]
        folder = Path(__file__).parent / f".test-db-{uuid4().hex}"
        folder.mkdir()
        path = folder / "review.db"

        def cleanup():
            for item in folder.iterdir():
                item.unlink()
            folder.rmdir()

        self.addCleanup(cleanup)
        initialize_database(path)
        store_analysis(events, alerts, path)
        stored_events, stored_alerts = get_events(path), get_alerts(path)
        persisted_alert = next(item for item in stored_alerts if item["rule_id"] == "ACCOUNT-001")
        explanation = build_alert_explanation(
            persisted_alert, stored_events, original_batch_events=events
        )
        self.assertTrue(explanation["available"])
        self.assertEqual(explanation["rule_id"], "ACCOUNT-001")
        self.assertTrue(all(item["simulated"] == 1 for item in explanation["related_events"]))
        self.assertEqual(
            [item["event_id"] for item in explanation["related_events"]],
            persisted_alert["related_event_ids"],
        )

    def test_explanation_is_derived_from_replay_not_free_form_description(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-001"])
        alert = run_all_detectors(scenario["events"])["AUTH-001"][0]
        expected = build_alert_explanation(
            alert, scenario["events"], original_batch_events=scenario["events"]
        )
        alert["description"] = "This arbitrary text claims the linked records mean something else."
        actual = build_alert_explanation(
            alert, scenario["events"], original_batch_events=scenario["events"]
        )
        self.assertEqual(actual["qualification"], expected["qualification"])
        self.assertNotIn("arbitrary text", actual["qualification"])

    def test_missing_original_batch_context_withholds_explanation(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-001"])
        alert = run_all_detectors(scenario["events"])["AUTH-001"][0]
        alert["alert_id"] = "ALERT-CONTEXT-MISSING"
        result = build_alert_explanation(alert, scenario["events"])
        self.assertFalse(result["available"])
        self.assertEqual(result["status"], "context_unavailable")
        self.assertIn("batch membership", result["reason"])

    def test_batches_are_never_combined_to_manufacture_replay_context(self):
        positive_scenarios = [
            item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-001"]
        ][:2]
        original_batch = copy.deepcopy(positive_scenarios[0]["events"])
        other_batch = copy.deepcopy(positive_scenarios[1]["events"])
        alert = run_all_detectors(original_batch)["AUTH-001"][0]
        alert["alert_id"] = "ALERT-BATCH-ONE"
        all_persisted_events = [*original_batch, *other_batch]

        # Database contents identify linked rows but do not establish which rows
        # were processed together when this alert was originally made.
        missing = build_alert_explanations([alert], all_persisted_events, {})[0]
        self.assertEqual(missing["status"], "context_unavailable")

        # Supplying the exact recorded first-batch context allows a truthful replay.
        replayed = build_alert_explanations(
            [alert], all_persisted_events, {"ALERT-BATCH-ONE": original_batch}
        )[0]
        self.assertTrue(replayed["available"])
        self.assertEqual(
            [event["event_id"] for event in replayed["related_events"]],
            alert["related_event_ids"],
        )

    def test_semantic_duplicate_alerts_with_different_ids_are_withheld_as_a_group(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-001"])
        alert = copy.deepcopy(run_all_detectors(scenario["events"])["AUTH-001"][0])
        first = {**alert, "alert_id": "ALERT-DUPLICATE-A"}
        second = {**alert, "alert_id": "ALERT-DUPLICATE-B"}
        contexts = {
            "ALERT-DUPLICATE-A": scenario["events"],
            "ALERT-DUPLICATE-B": scenario["events"],
        }
        results = build_alert_explanations([first, second], scenario["events"], contexts)
        self.assertEqual([item["status"] for item in results], ["duplicate", "duplicate"])
        self.assertTrue(all(not item["available"] for item in results))

    def test_semantic_duplicates_with_reordered_contributor_ids_are_withheld(self):
        scenario = next(item for item in VALID_SCENARIOS if item["expected_alerts"]["AUTH-001"])
        alert = copy.deepcopy(run_all_detectors(scenario["events"])["AUTH-001"][0])
        first = {**alert, "alert_id": "ALERT-ORDER-DUPLICATE-A"}
        second = {
            **alert,
            "alert_id": "ALERT-ORDER-DUPLICATE-B",
            "related_event_ids": list(reversed(alert["related_event_ids"])),
        }
        contexts = {
            "ALERT-ORDER-DUPLICATE-A": scenario["events"],
            "ALERT-ORDER-DUPLICATE-B": scenario["events"],
        }
        results = build_alert_explanations(
            [first, second], scenario["events"], contexts
        )
        self.assertEqual([item["status"] for item in results], ["duplicate", "duplicate"])
        self.assertTrue(all(not item["available"] for item in results))

    def test_legitimate_distinct_alerts_for_one_rule_remain_explainable(self):
        events = [
            {"event_id": "SIM-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-0001", "username": "fictional_user_01",
             "event_type": "login_success", "simulated_source_id": "sim_src_01",
             "timestamp": "2026-01-15T07:00:00Z", "simulated": True},
            {"event_id": "SIM-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-0001", "username": "fictional_user_01",
             "event_type": "login_success", "simulated_source_id": "sim_src_01",
             "timestamp": "2026-01-15T19:00:00Z", "simulated": True},
        ]
        alerts = run_all_detectors(events)["AUTH-003"]
        alerts[0]["alert_id"] = "ALERT-DISTINCT-A"
        alerts[1]["alert_id"] = "ALERT-DISTINCT-B"
        contexts = {alert["alert_id"]: events for alert in alerts}
        results = build_alert_explanations(alerts, events, contexts)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(item["available"] for item in results))
        self.assertEqual(len({tuple(item["related_event_ids"]) for item in alerts}), 2)

    def test_readme_documents_current_baseline_consistency_and_root_path(self):
        readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
        self.assertIn(r"C:\Users\KC-USER 63\UG-iEnabler-AI-Shield", readme)
        self.assertIn("Do not work in the nested `UG-iEnabler-AI-Shield` copy", readme)
        self.assertIn("structurally valid recognized-code substitution can pass those checks", readme)
        self.assertIn("replays the linked event against the current in-code version-1 baseline", readme)
        self.assertIn("does not prove who authorized that baseline", readme)
        self.assertIn("schema v2 stores event-to-alert links but not the original detection batch", readme)


class EvaluationDashboardTests(unittest.TestCase):
    def test_report_view_keeps_metric_levels_and_invalid_checks_separate(self):
        report = run_evaluation()
        view = evaluation_view_data(report)
        self.assertEqual(view["scenario_level_overall"], report["overall"]["scenario_level"])
        self.assertEqual(view["alert_level_overall"], report["overall"]["alert_level"])
        self.assertEqual(len(view["scenario_level_per_rule"]), 6)
        self.assertEqual(len(view["alert_level_per_rule"]), 6)
        self.assertEqual(len(view["scenario_rows"]), 18 * 6)
        self.assertEqual(view["invalid_input_checks"], report["invalid_input_checks"])
        self.assertEqual(view["invalid_input_checks"]["passed"], 101)
        self.assertNotIn("invalid_input_checks", view["scenario_level_overall"])
        self.assertNotIn("invalid_input_checks", view["alert_level_overall"])

    def test_incomplete_status_and_exceptions_are_visible_in_view_data(self):
        report = run_evaluation()
        report["passed"] = False
        report["evaluation_complete"] = False
        report["exceptions"] = [{"scenario_id": "V01", "rule_id": "AUTH-001", "error": "RuntimeError"}]
        report["scenario_results"][0]["rules"]["AUTH-001"].update(
            {"actual_alert_count": None, "scenario_class": None,
             "excluded_from_metrics": True, "alert_exact_match": False,
             "error": "unexpected RuntimeError"}
        )
        view = evaluation_view_data(report)
        self.assertFalse(view["evaluation_complete"])
        self.assertFalse(view["passed"])
        self.assertEqual(view["exceptions"], report["exceptions"])
        row = next(item for item in view["scenario_rows"] if item["scenario_id"] == "V01" and item["rule_id"] == "AUTH-001")
        self.assertEqual(row["result"], "EXCLUDED — detector exception")
        self.assertIsNone(row["actual_alerts"])

    def test_running_fixed_evaluation_does_not_call_simulator_or_storage_writes(self):
        with patch("app.simulator.generate_sample_events", side_effect=AssertionError("simulator called")) as simulator, \
             patch("app.storage.store_analysis", side_effect=AssertionError("storage write called")) as store, \
             patch("app.storage.initialize_database", side_effect=AssertionError("database setup called")) as setup:
            report = run_fixed_evaluation()
        self.assertTrue(report["evaluation_complete"])
        simulator.assert_not_called()
        store.assert_not_called()
        setup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
