"""All-rule cross-detector evaluation for the twelve additional Priority 1 rules.

V1 and v2 remain separate contracts. Every scenario is dispatched through all
six detectors in its own contract family, so cross-rule false positives are
counted. Expected labels are copied from the authored fixed scenario metadata.
"""
from copy import deepcopy
from typing import Any

from app.additional_evaluation import (
    BASE, RULE_IDS, V1_RULES, V2_RULES, SYNTHETIC_BASELINE_V1,
    build_additional_scenarios,
)
from app.log_parser import normalize_events
from app.event_contract_v2 import normalize_v2_events
from app.additional_rule_contract import RULES as V1_CONTRACT_RULES
from app.additional_evidence_verifier import verify_additional_alerts
from app.additional_v2_evidence_verifier import verify_additional_v2_alerts


def _dispatch_v1(events: Any) -> list[dict[str, Any]]:
    batch = normalize_events(events)
    alerts = []
    for detector in V1_RULES.values():
        alerts.extend(detector(batch))
    configuration = {
        rule_id: {field: spec[0] for field, spec in contract["config"].items()}
        for rule_id, contract in V1_CONTRACT_RULES.items()
    }
    replay = verify_additional_alerts(batch, configuration, alerts)
    return sorted(replay["verified_alerts"], key=lambda a: (a["rule_id"], a["detection_timestamp"], tuple(a["related_event_ids"])))


def _dispatch_v2(events: Any, baseline: Any) -> list[dict[str, Any]]:
    batch = normalize_v2_events(events)
    alerts = []
    for rule_id, detector in V2_RULES.items():
        if rule_id == "SESSION-001":
            found = detector(batch, maximum_active_sessions=2)
        elif rule_id == "SESSION-003":
            found = detector(batch, minimum_sessions=3, time_window_seconds=60)
        elif rule_id == "PRIV-003":
            found = detector(batch, baseline)
        else:
            found = detector(batch)
        alerts.extend(found)
    configuration = {
        "SESSION-001": {"maximum_active_sessions": 2},
        "SESSION-002": {},
        "SESSION-003": {"minimum_sessions": 3, "time_window_seconds": 60},
        "PRIV-001": {},
        "PRIV-002": {},
        "PRIV-003": {},
    }
    replay = verify_additional_v2_alerts(batch, configuration, baseline, alerts)
    return sorted(replay["verified_alerts"], key=lambda a: (a["rule_id"], a["detection_timestamp"], tuple(a["related_event_ids"])))


def evaluate_additional_cross_rule_scenarios(
    scenarios: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate all six matching-contract detectors against each of 24 cases."""
    cases = build_additional_scenarios() if scenarios is None else scenarios
    if not isinstance(cases, list) or not cases:
        raise ValueError("A non-empty scenario list is required")
    ids = [s.get("scenario_id") for s in cases if isinstance(s, dict)]
    if len(ids) != len(cases) or any(not isinstance(x, str) or not x for x in ids) or len(ids) != len(set(ids)):
        raise ValueError("Scenario IDs must be non-empty and unique")

    metrics = {r: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "positive_scenarios": 0, "negative_scenarios": 0}
               for r in RULE_IDS}
    results, replay_mismatches, cross_rule_false_positives = [], [], []
    for scenario in cases:
        required_fields = {"scenario_id", "rule_id", "contract_version", "expected_alert", "events", "baseline"}
        if not isinstance(scenario, dict) or set(scenario) != required_fields:
            raise ValueError("Scenario fields do not match the fixed-label Priority 1 schema")
        rule_id = scenario["rule_id"]
        if rule_id not in RULE_IDS or scenario["contract_version"] not in {"v1", "v2"} or type(scenario["expected_alert"]) is not bool:
            raise ValueError("Scenario rule, contract version, or expected label is invalid")
        family = set(V1_RULES if scenario["contract_version"] == "v1" else V2_RULES)
        if rule_id not in family:
            raise ValueError("Scenario rule does not belong to its event contract")
        dispatch = _dispatch_v1 if scenario["contract_version"] == "v1" else lambda e: _dispatch_v2(e, scenario["baseline"])
        alerts = dispatch(deepcopy(scenario["events"]))
        replay = dispatch(list(reversed(deepcopy(scenario["events"]))))
        observed = sorted({a["rule_id"] for a in alerts})
        replay_ids = sorted({a["rule_id"] for a in replay})
        if replay_ids != observed:
            replay_mismatches.append(scenario["scenario_id"])
        expected = [rule_id] if scenario["expected_alert"] else []
        if observed != expected:
            results_passed = False
        else:
            results_passed = True
        if any(r != rule_id for r in observed) or (scenario["expected_alert"] and rule_id not in observed):
            if any(r != rule_id for r in observed):
                cross_rule_false_positives.append(scenario["scenario_id"])
        for current in family:
            positive = current == rule_id and scenario["expected_alert"]
            negative = not positive
            actual = current in observed
            m = metrics[current]
            m["positive_scenarios" if positive else "negative_scenarios"] += 1
            if positive and actual:
                m["tp"] += 1
            elif positive:
                m["fn"] += 1
            elif actual:
                m["fp"] += 1
            else:
                m["tn"] += 1
        results.append({
            "scenario_id": scenario["scenario_id"],
            "contract_version": scenario["contract_version"],
            "expected_rule_ids": expected,
            "observed_rule_ids": observed,
            "passed": results_passed,
        })

    per_rule = {}
    for rule_id, m in metrics.items():
        tp, fp, fn = m["tp"], m["fp"], m["fn"]
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        per_rule[rule_id] = {**m, "precision": precision, "recall": recall,
            "f1": (2 * precision * recall / (precision + recall)
                   if precision is not None and recall is not None and precision + recall else None)}
    coverage_gaps = [r for r, m in metrics.items() if not m["positive_scenarios"] or not m["negative_scenarios"]]
    return {
        "status": "complete" if not coverage_gaps and not replay_mismatches and all(r["passed"] for r in results) else "incomplete",
        "scenario_count": len(cases),
        "rule_count": len(RULE_IDS),
        "coverage_gaps": coverage_gaps,
        "replay_mismatches": replay_mismatches,
        "cross_rule_false_positive_scenarios": cross_rule_false_positives,
        "per_rule": per_rule,
        "scenario_results": results,
        "limitations": [
            "Only two authored synthetic scenarios per rule are supplied; each rule is evaluated over its own contract family's scenarios.",
            "Scenario-level metrics are functional checks, not estimates of real-world detection quality.",
            "V1 and v2 event contracts remain separate and are not combined into a single event batch.",
            "All detections are advisory and no live system or automated response is involved.",
        ],
    }
