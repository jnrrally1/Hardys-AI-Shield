"""Tests for the pure synthetic v1-v4 additional-security pipeline facade."""
import sqlite3
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from app.additional_security_pipeline import (
    AdditionalSecurityPipelineError, PIPELINE_STAGE_ORDER, run_additional_security_pipeline,
)
from app.additional_evaluation import build_additional_scenarios
from app.additional_rules_integration import detect_additional_rules
from app.priority2_complete_synthetic_scenarios import build_priority2_complete_scenarios
from app.priority3_synthetic_scenarios import build_priority3_scenarios


def _fixtures():
    p1_v1 = next(item for item in build_additional_scenarios()
                 if item["contract_version"] == "v1" and item["expected_alert"])
    p1_v2 = next(item for item in build_additional_scenarios()
                 if item["contract_version"] == "v2" and item["expected_alert"])
    p2 = next(item for item in build_priority2_complete_scenarios()
              if item["expected_rule_ids"])
    p3 = build_priority3_scenarios()[0]
    return {
        "v1": (p1_v1["events"], None),
        "v2": (p1_v2["events"], p1_v2["baseline"]),
        "v3": (p2["events"], None),
        "v4": (p3["events"], None),
    }


def _stamp(seconds):
    return (datetime(2026, 1, 1, 10, 0, 0) + timedelta(seconds=seconds)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _correlation_chain():
    def event_id(number):
        return "SIM-" + f"{number:032x}" + "-0001"
    v1_events = [
        {"event_id": event_id(i), "username": "fictional_user_01", "event_type": "login_failed",
         "simulated_source_id": "sim_src_01", "timestamp": _stamp(i), "simulated": True}
        for i in (1, 2, 3)
    ]
    v1_events.append({"event_id": event_id(4), "username": "fictional_user_01",
                      "event_type": "login_success", "simulated_source_id": "sim_src_01",
                      "timestamp": _stamp(10), "simulated": True})
    v2_events = [{
        "event_id": event_id(10), "event_version": 2, "event_type": "role_changed",
        "username": "fictional_user_02", "simulated_source_id": "sim_src_01",
        "timestamp": _stamp(20), "simulated": True, "change_ref": "SIMREF-change0001",
        "actor_username": "fictional_user_01", "target_username": "fictional_user_02",
        "role_before": "student", "role_after": "staff",
    }]
    v3_events = [{
        "event_id": event_id(20), "event_version": 3, "event_type": "data_export_observed",
        "username": "fictional_user_01", "simulated_source_id": "sim_src_01",
        "timestamp": _stamp(30), "simulated": True, "operation_ref": "SIMREF-operation0001",
        "data_flow_ref": "SIMREF-dataflow0001", "export_ref": "SIMREF-export0001",
        "record_category": "results", "record_count": 25,
        "owner_username": "fictional_user_02", "authorization_decision": "allowed",
        "export_format": "csv",
    }]
    return {"v1": v1_events, "v2": v2_events, "v3": v3_events}


class AdditionalSecurityPipelineTests(unittest.TestCase):
    def test_dispatches_each_contract_through_existing_rule_family(self):
        fixtures = _fixtures()
        for version in ("v1", "v2", "v3", "v4"):
            with self.subTest(contract=version):
                events, baseline = fixtures[version]
                result = run_additional_security_pipeline(
                    {version: events}, v2_baseline=baseline
                )
                self.assertEqual(result["status"], "complete")
                self.assertTrue(result["advisory_only"])
                self.assertEqual(result["stage_order"], list(PIPELINE_STAGE_ORDER))
                self.assertGreater(result["counts"]["detected_alerts"], 0)
                self.assertEqual({row["contract_version"] for row in result["triage_rows"]}, {version})

    def test_triage_consumes_unique_alerts_after_overlap_deduplication(self):
        events, _ = _fixtures()["v1"]
        alert = detect_additional_rules("v1", events)[0]
        with patch("app.additional_security_pipeline.detect_additional_rules",
                   return_value=[alert, alert]):
            result = run_additional_security_pipeline({"v1": events})
        self.assertEqual(result["counts"]["detected_alerts"], 2)
        self.assertEqual(result["overlap_result"]["duplicate_observations_suppressed"], 1)
        self.assertEqual(len(result["deduplicated_alerts"]), 1)
        self.assertEqual(result["counts"]["triage_rows"], 1)

    def test_pipeline_correlates_a_complete_cross_contract_chain(self):
        v2_baseline = next(item["baseline"] for item in build_additional_scenarios()
                           if item["contract_version"] == "v2" and item["baseline"] is not None)
        result = run_additional_security_pipeline(_correlation_chain(), v2_baseline=v2_baseline)
        self.assertEqual(len(result["correlated_incidents"]), 1)
        self.assertEqual(result["correlated_incidents"][0]["correlation_rule_id"], "CORR-001")
        self.assertEqual(result["correlated_incidents"][0]["status"], "advisory_review")

    def test_empty_inputs_return_empty_stages_without_opening_database(self):
        with patch("sqlite3.connect", side_effect=AssertionError("pipeline must not open SQLite")):
            result = run_additional_security_pipeline({})
        self.assertEqual(result["alerts"], [])
        self.assertIsNone(result["overlap_result"])
        self.assertEqual(result["correlated_incidents"], [])
        self.assertEqual(result["triage_rows"], [])
        self.assertEqual(result["stage_order"], list(PIPELINE_STAGE_ORDER))

    def test_v2_baseline_is_required_only_for_non_empty_v2_batch(self):
        events, baseline = _fixtures()["v2"]
        with self.assertRaises(AdditionalSecurityPipelineError):
            run_additional_security_pipeline({"v2": events})
        with self.assertRaises(AdditionalSecurityPipelineError):
            run_additional_security_pipeline({"v1": _fixtures()["v1"][0]}, v2_baseline=baseline)

    def test_rejects_unknown_contract_and_invalid_batch_types(self):
        with self.assertRaises(AdditionalSecurityPipelineError):
            run_additional_security_pipeline({"v5": []})
        with self.assertRaises(AdditionalSecurityPipelineError):
            run_additional_security_pipeline({"v1": {}})
        with self.assertRaises(AdditionalSecurityPipelineError):
            run_additional_security_pipeline([])

    def test_invalid_overlap_window_is_reported_as_pipeline_validation_error(self):
        events, _ = _fixtures()["v1"]
        with self.assertRaises(AdditionalSecurityPipelineError):
            run_additional_security_pipeline({"v1": events}, overlap_window_seconds=True)


if __name__ == "__main__":
    unittest.main()
