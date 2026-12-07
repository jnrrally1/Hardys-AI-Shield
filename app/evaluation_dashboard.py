"""Presentation adapter for the existing offline evaluation harness.

All detectors, scenarios, expected outputs, and metric calculations remain in
``app.evaluation``. This module only invokes that implementation and reshapes
its report for display; it performs no database or file writes.
"""

from typing import Any

from app.evaluation import format_report, run_evaluation


def run_fixed_evaluation() -> dict[str, Any]:
    """Run the approved fixed evaluation in memory through its existing API."""
    return run_evaluation()


def evaluation_view_data(report: dict[str, Any]) -> dict[str, Any]:
    """Prepare display rows without recalculating or changing report metrics."""
    if not isinstance(report, dict):
        raise ValueError("Evaluation report is invalid")
    required = {
        "passed", "evaluation_complete", "scenario_count", "expected_alert_count",
        "actual_alert_count", "per_rule", "overall", "invalid_input_checks",
        "exceptions", "scenario_results",
    }
    if not required.issubset(report):
        raise ValueError("Evaluation report is incomplete")

    scenario_rows = []
    for scenario in report["scenario_results"]:
        rules = scenario.get("rules", {})
        for rule_id, outcome in rules.items():
            if outcome.get("excluded_from_metrics"):
                status = "EXCLUDED — detector exception"
            elif outcome.get("alert_exact_match"):
                status = "MATCH"
            else:
                status = "MISMATCH"
            scenario_rows.append({
                "scenario_id": scenario.get("scenario_id"),
                "scenario": scenario.get("label"),
                "rule_id": rule_id,
                "expected_alerts": outcome.get("expected_alert_count"),
                "actual_alerts": outcome.get("actual_alert_count"),
                "result": status,
                "error": outcome.get("error"),
            })

    rule_scenario_metrics = []
    rule_alert_metrics = []
    for rule_id, values in report["per_rule"].items():
        scenario_metric = values["scenario_level"]
        alert_metric = values["alert_level"]
        rule_scenario_metrics.append({"rule_id": rule_id, **scenario_metric})
        rule_alert_metrics.append({"rule_id": rule_id, **alert_metric})

    return {
        "evaluation_complete": report["evaluation_complete"],
        "passed": report["passed"],
        "scenario_count": report["scenario_count"],
        "expected_alert_count": report["expected_alert_count"],
        "actual_alert_count": report["actual_alert_count"],
        "scenario_level_overall": report["overall"]["scenario_level"],
        "alert_level_overall": report["overall"]["alert_level"],
        "scenario_level_per_rule": rule_scenario_metrics,
        "alert_level_per_rule": rule_alert_metrics,
        "scenario_rows": scenario_rows,
        "invalid_input_checks": report["invalid_input_checks"],
        "exceptions": list(report["exceptions"]),
        "formatted_report": format_report(report),
    }
