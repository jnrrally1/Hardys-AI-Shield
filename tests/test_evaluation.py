"""Tests for the offline fictional evaluation harness; storage paths are temporary."""

import copy
import unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

import app.evaluation as evaluation
from app.evaluation import (
    _metrics,
    format_report,
    run_all_detectors,
    run_evaluation,
    run_invalid_input_checks,
)
from app.evaluation_scenarios import RULE_IDS, VALID_SCENARIOS, invalid_event_scenarios
from app.dashboard_data import verified_simulated_alerts
from app.log_parser import normalize_events
from app.storage import (
    DASHBOARD_SCHEMA_VERSION,
    get_alerts,
    get_events,
    initialize_database,
    store_analysis,
)


def temporary_database(test_case: unittest.TestCase) -> Path:
    folder = Path(__file__).parent / f".test-db-{uuid4().hex}"
    folder.mkdir()
    path = folder / "evaluation.db"

    def cleanup() -> None:
        for item in folder.iterdir():
            item.unlink()
        folder.rmdir()

    test_case.addCleanup(cleanup)
    return path


class OfflineEvaluationTests(unittest.TestCase):
    def test_frozen_catalogue_has_18_valid_unique_contract_batches(self):
        self.assertEqual(len(VALID_SCENARIOS), 18)
        all_ids = []
        for scenario in VALID_SCENARIOS:
            normalized = normalize_events(scenario["events"])
            all_ids.extend(event["event_id"] for event in normalized)
            self.assertEqual(set(scenario["expected_alerts"]), set(RULE_IDS))
        self.assertEqual(len(all_ids), len(set(all_ids)))

    def test_all_scenarios_match_exact_expected_alerts_and_counts(self):
        report = run_evaluation()
        self.assertTrue(report["passed"], report["failures"])
        self.assertEqual(report["scenario_count"], 18)
        self.assertEqual(report["expected_alert_count"], 14)
        self.assertEqual(report["actual_alert_count"], 14)
        self.assertEqual(report["overall"]["scenario_level"]["tp"], 12)
        self.assertEqual(report["overall"]["scenario_level"]["tn"], 96)
        self.assertEqual(report["overall"]["alert_level"]["tp"], 14)
        self.assertEqual(report["overall"]["alert_level"]["fp"], 0)
        self.assertEqual(report["overall"]["alert_level"]["fn"], 0)
        for rule_id in RULE_IDS:
            self.assertEqual(report["per_rule"][rule_id]["alert_level"]["fp"], 0)
            self.assertEqual(report["per_rule"][rule_id]["alert_level"]["fn"], 0)

    def test_repeated_runs_and_terminal_report_are_identical(self):
        first = run_evaluation()
        second = run_evaluation()
        self.assertEqual(first, second)
        self.assertEqual(format_report(first), format_report(second))

    def test_invalid_batches_and_configurations_are_rejected_separately(self):
        results = run_invalid_input_checks()
        self.assertGreater(results["total"], 0)
        self.assertEqual(results["passed"], results["total"])
        self.assertEqual(results["failed"], 0)
        self.assertEqual(len(invalid_event_scenarios()), 10)

    def test_metric_na_handling(self):
        result = _metrics(0, 0, 0, 2)
        self.assertEqual(result["tn"], 2)
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])
        self.assertIsNone(result["f1"])
        self.assertEqual(_metrics(1, 0, 0, None)["f1"], 1.0)

    def test_zero_precision_and_recall_produce_zero_f1_when_defined(self):
        result = _metrics(0, 1, 1, None)
        self.assertEqual(result["precision"], 0)
        self.assertEqual(result["recall"], 0)
        self.assertEqual(result["f1"], 0)

    def _run_with_detector_exception(self, affected_event_id):
        original_run_rule = evaluation._run_rule

        def raise_for_target(rule_id, events):
            if rule_id == "AUTH-001" and events[0]["event_id"] == affected_event_id:
                raise RuntimeError("fictional detector failure")
            return original_run_rule(rule_id, events)

        no_invalid_checks = {"total": 0, "passed": 0, "failed": 0, "failures": []}
        with patch.object(evaluation, "_run_rule", side_effect=raise_for_target), \
             patch.object(evaluation, "run_invalid_input_checks", return_value=no_invalid_checks):
            return run_evaluation()

    def test_unexpected_exception_in_expected_negative_pair_is_excluded(self):
        # V02 expects no AUTH-001 alert; an exception must not become a TN.
        report = self._run_with_detector_exception("SIM-00000000000000000000000000000004-0001")
        result = next(item for item in report["scenario_results"] if item["scenario_id"] == "V02")
        self.assertFalse(report["passed"])
        self.assertFalse(report["evaluation_complete"])
        self.assertEqual(report["exception_count"], 1)
        self.assertEqual(report["exceptions"][0]["scenario_id"], "V02")
        self.assertEqual(report["exceptions"][0]["rule_id"], "AUTH-001")
        self.assertIsNone(result["rules"]["AUTH-001"]["scenario_class"])
        self.assertTrue(result["rules"]["AUTH-001"]["excluded_from_metrics"])
        metrics = report["per_rule"]["AUTH-001"]
        self.assertEqual(metrics["scenario_level"], {
            "tp": 2, "fp": 0, "fn": 0, "tn": 15,
            "precision": 1.0, "recall": 1.0, "f1": 1.0, "accuracy": 1.0,
        })
        self.assertEqual(metrics["excluded_scenario_pairs"], 1)
        self.assertIn("INCOMPLETE", format_report(report))

    def test_unexpected_exception_in_expected_positive_pair_is_excluded(self):
        # V01 expects one AUTH-001 alert; the unavailable result is not an FN.
        report = self._run_with_detector_exception("SIM-00000000000000000000000000000001-0001")
        result = next(item for item in report["scenario_results"] if item["scenario_id"] == "V01")
        self.assertFalse(report["passed"])
        self.assertIsNone(result["rules"]["AUTH-001"]["actual_alert_count"])
        self.assertIsNone(result["rules"]["AUTH-001"]["scenario_class"])
        metrics = report["per_rule"]["AUTH-001"]
        self.assertEqual(metrics["scenario_level"]["tp"], 1)
        self.assertEqual(metrics["scenario_level"]["fn"], 0)
        self.assertEqual(metrics["scenario_level"]["tn"], 16)
        self.assertEqual(metrics["excluded_scenario_pairs"], 1)
        self.assertEqual(metrics["alert_level"]["fn"], 0)
        self.assertEqual(metrics["excluded_alert_pairs"], 1)

    def test_overlapping_alerts_persist_atomically_and_dashboard_verifies(self):
        overlap = next(item for item in VALID_SCENARIOS if item["scenario_id"] == "V16")
        overlap_outputs = run_all_detectors(copy.deepcopy(overlap["events"]))
        overlap_alerts = [alert for rule_id in RULE_IDS for alert in overlap_outputs[rule_id]]
        self.assertEqual([alert["rule_id"] for alert in overlap_alerts], ["AUTH-001", "ACCOUNT-003"])
        database_path = temporary_database(self)
        initialize_database(database_path)
        expected_total = 0
        for scenario in VALID_SCENARIOS:
            outputs = run_all_detectors(copy.deepcopy(scenario["events"]))
            alerts = [alert for rule_id in RULE_IDS for alert in outputs[rule_id]]
            expected_total += len(alerts)
            store_analysis(copy.deepcopy(scenario["events"]), alerts, database_path)
        saved_events = get_events(database_path)
        saved_alerts = get_alerts(database_path)
        eligible, excluded = verified_simulated_alerts(saved_alerts, saved_events)
        self.assertEqual(DASHBOARD_SCHEMA_VERSION, 2)
        self.assertEqual(excluded, 0)
        self.assertEqual(len(saved_alerts), expected_total)
        self.assertEqual(len(eligible), expected_total)
        self.assertEqual({alert["rule_id"] for alert in eligible}, set(RULE_IDS))

    def test_invalid_batch_does_not_write_partial_records(self):
        valid_prefix = copy.deepcopy(VALID_SCENARIOS[0]["events"][:2])
        malformed = copy.deepcopy(VALID_SCENARIOS[0]["events"][2])
        malformed["simulated"] = False
        database_path = temporary_database(self)
        initialize_database(database_path)
        with self.assertRaises(ValueError):
            store_analysis([*valid_prefix, malformed], [], database_path)
        self.assertEqual(get_events(database_path), [])
        self.assertEqual(get_alerts(database_path), [])


if __name__ == "__main__":
    unittest.main()
