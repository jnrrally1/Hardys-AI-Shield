"""Fixed-label evaluation harness for all Priority 2 contract-v3 rules.

Labels are scenario-level expected rule IDs. Evaluation uses only explicitly
synthetic, versioned event batches and reports rule-wise confusion metrics.
"""
from __future__ import annotations

from typing import Any, Iterable

from app.event_contract_v3 import normalize_v3_events
from app.priority2_detections import (
    detect_sql_injection_indicators, detect_xss_indicators, detect_csrf_indicators,
    detect_path_traversal_indicators, detect_file_inclusion_indicators,
    detect_command_injection_indicators, detect_directory_enumeration_indicators,
    detect_sensitive_endpoint_probing, detect_suspicious_http_method_usage,
    detect_malformed_request_anomalies, detect_excessive_api_requests,
    detect_api_endpoint_enumeration, detect_api_authorization_denial_burst,
    detect_synthetic_token_reference_reuse, detect_api_role_privilege_violations,
    detect_api_parameter_manipulation_anomalies, detect_api_response_anomalies,
    detect_api_account_switching, detect_api_rate_limit_violations,
    detect_api_authentication_bypass_indicators, detect_excessive_data_record_access,
    detect_bulk_data_extraction, detect_sensitive_data_access_anomalies,
    detect_unusual_download_activity, detect_repeated_export_activity,
    detect_unauthorized_data_modification_attempts, detect_data_deletion_anomalies,
    detect_unusual_data_access_timing, detect_cross_account_data_access,
    detect_data_access_export_sequences,
)
from app.priority2_evidence_verifier import (
    Priority2EvidenceError, verify_priority2_batch1_alerts,
)
from app.priority2_rule_contract import RULES

DETECTORS = {
    "WEB-001": detect_sql_injection_indicators,
    "WEB-002": detect_xss_indicators,
    "WEB-003": detect_csrf_indicators,
    "WEB-004": detect_path_traversal_indicators,
    "WEB-005": detect_file_inclusion_indicators,
    "WEB-006": detect_command_injection_indicators,
    "WEB-007": detect_directory_enumeration_indicators,
    "WEB-008": detect_sensitive_endpoint_probing,
    "WEB-009": detect_suspicious_http_method_usage,
    "WEB-010": detect_malformed_request_anomalies,
    "API-001": detect_excessive_api_requests,
    "API-002": detect_api_endpoint_enumeration,
    "API-003": detect_api_authorization_denial_burst,
    "API-004": detect_synthetic_token_reference_reuse,
    "API-005": detect_api_role_privilege_violations,
    "API-006": detect_api_parameter_manipulation_anomalies,
    "API-007": detect_api_response_anomalies,
    "API-008": detect_api_account_switching,
    "API-009": detect_api_rate_limit_violations,
    "API-010": detect_api_authentication_bypass_indicators,
    "DATA-001": detect_excessive_data_record_access,
    "DATA-002": detect_bulk_data_extraction,
    "DATA-003": detect_sensitive_data_access_anomalies,
    "DATA-004": detect_unusual_download_activity,
    "DATA-005": detect_repeated_export_activity,
    "DATA-006": detect_unauthorized_data_modification_attempts,
    "DATA-007": detect_data_deletion_anomalies,
    "DATA-008": detect_unusual_data_access_timing,
    "DATA-009": detect_cross_account_data_access,
    "DATA-010": detect_data_access_export_sequences,
}


class Priority2EvaluationError(ValueError):
    """The fixed-label evaluation dataset or coverage is invalid."""


def detect_all_priority2_rules(events: Any) -> list[dict[str, Any]]:
    """Run every detector once and return deterministic, contract-validated alerts."""
    normalized = normalize_v3_events(events)
    alerts = []
    for rule_id in RULES:
        alerts.extend(DETECTORS[rule_id](normalized))
    return sorted(alerts, key=lambda alert: (
        alert["rule_id"], alert["detection_timestamp"], tuple(alert["related_event_ids"])
    ))


def evaluate_priority2_labeled_scenarios(
    scenarios: Any, required_rule_ids: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Compare detector outputs with fixed labels and require positive/negative coverage.

    Each scenario has exactly: scenario_id, events, expected_rule_ids. The labels
    describe expected rule presence for the entire batch, not individual events.
    """
    required = set(RULES if required_rule_ids is None else required_rule_ids)
    if not required or not required.issubset(RULES):
        raise Priority2EvaluationError("Required rule coverage contains unsupported IDs")
    if not isinstance(scenarios, (list, tuple)) or not scenarios:
        raise Priority2EvaluationError("A non-empty fixed-label scenario set is required")
    ids = set()
    counts = {rule_id: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "positive_scenarios": 0,
                        "negative_scenarios": 0} for rule_id in required}
    replay_results = []
    for scenario in scenarios:
        if not isinstance(scenario, dict) or set(scenario) != {
            "scenario_id", "events", "expected_rule_ids"
        }:
            raise Priority2EvaluationError("Scenario fields do not match the fixed-label schema")
        scenario_id = scenario["scenario_id"]
        labels = scenario["expected_rule_ids"]
        if (not isinstance(scenario_id, str) or not scenario_id.strip() or scenario_id in ids
                or not isinstance(labels, (list, tuple))
                or any(not isinstance(rule_id, str) or rule_id not in RULES for rule_id in labels)
                or len(labels) != len(set(labels))):
            raise Priority2EvaluationError("Scenario identity or expected labels are invalid")
        ids.add(scenario_id)
        if not set(labels).issubset(required):
            raise Priority2EvaluationError("Scenario labels include rules outside the evaluation scope")
        events = normalize_v3_events(scenario["events"])
        alerts = detect_all_priority2_rules(events)
        actual = {alert["rule_id"] for alert in alerts}
        try:
            replay = verify_priority2_batch1_alerts(events, alerts)
            replay_status = "matched" if replay.get("verified") is True else "mismatch"
        except Priority2EvidenceError:
            replay_status = "mismatch"
        replay_results.append({"scenario_id": scenario_id, "replay_status": replay_status,
                               "expected_rule_ids": sorted(labels), "actual_rule_ids": sorted(actual)})
        expected = set(labels)
        for rule_id in required:
            truth, prediction = rule_id in expected, rule_id in actual
            key = "tp" if truth and prediction else "fn" if truth else "fp" if prediction else "tn"
            counts[rule_id][key] += 1
            counts[rule_id]["positive_scenarios" if truth else "negative_scenarios"] += 1

    metrics = {}
    for rule_id, values in sorted(counts.items()):
        tp, fp, fn = values["tp"], values["fp"], values["fn"]
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision is not None and recall is not None and precision + recall else None)
        metrics[rule_id] = {**values, "precision": precision, "recall": recall, "f1": f1}
    uncovered = sorted(rule_id for rule_id, value in counts.items()
                       if value["positive_scenarios"] == 0 or value["negative_scenarios"] == 0)
    replay_mismatches = [item["scenario_id"] for item in replay_results
                         if item["replay_status"] != "matched"]
    complete = not uncovered and not replay_mismatches
    return {
        "evaluation_contract_version": "priority2-fixed-label-evaluation-v1",
        "status": "complete" if complete else "incomplete_or_invalid",
        "scenario_count": len(scenarios),
        "evaluated_rule_ids": sorted(required),
        "rule_metrics": metrics,
        "coverage_gaps": uncovered,
        "independent_replay_mismatches": replay_mismatches,
        "scenario_results": replay_results,
        "limitations": [
            "Metrics are only as representative as the supplied fixed synthetic labels.",
            "Scenario-level metrics do not establish real-world detection performance.",
            "Replay and SHA-256 checks do not establish authenticity, authorization or provenance.",
        ],
    }
