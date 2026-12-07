"""Deterministic, offline evaluation harness for the fictional rule catalogue.

Running ``python -m app.evaluation`` prints a report and performs no database
or network operations. Persistence is exercised only by temporary-database tests.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_multiple_account_failures,
    detect_repeated_failed_logins,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
    detect_unusual_logins,
)
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.evaluation_scenarios import RULE_IDS, VALID_SCENARIOS, invalid_event_scenarios

_DETECTORS: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "AUTH-001": detect_repeated_failed_logins,
    "AUTH-002": detect_multiple_account_failures,
    "AUTH-003": detect_unusual_logins,
    "ACCOUNT-001": detect_repeated_mfa_failures,
    "ACCOUNT-002": detect_repeated_password_reset_requests,
    "ACCOUNT-003": detect_account_lock_after_auth_failures,
}


def _run_rule(rule_id: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    detector = _DETECTORS[rule_id]
    if rule_id == "AUTH-003":
        return detector(events, deepcopy(FICTIONAL_LOGIN_BASELINES_V1))
    return detector(events)


def run_all_detectors(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Run every approved detector against one valid fictional batch."""
    return {rule_id: _run_rule(rule_id, events) for rule_id in RULE_IDS}


def _alert_key(alert: dict[str, Any]) -> tuple[Any, ...]:
    """Identity for one-to-one matching; rule ID prevents cross-rule matches."""
    return (
        alert.get("rule_id"),
        tuple(alert.get("related_event_ids", ())),
        alert.get("username"),
        alert.get("detection_timestamp"),
    )


def _metrics(tp: int, fp: int, fn: int, tn: int | None) -> dict[str, Any]:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1_denominator = 2 * tp + fp + fn
    f1 = 2 * tp / f1_denominator if f1_denominator else None
    result = {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}
    if tn is not None:
        result["tn"] = tn
        total = tp + fp + fn + tn
        result["accuracy"] = (tp + tn) / total if total else None
    return result


def _match_alerts(expected: list[dict[str, Any]], actual: list[dict[str, Any]]) -> tuple[dict[str, int], list[str]]:
    """Match each expected alert at most once and flag field-level mismatches."""
    remaining = list(enumerate(actual))
    counts = {"tp": 0, "fp": 0, "fn": 0}
    issues: list[str] = []
    for expected_alert in expected:
        key = _alert_key(expected_alert)
        candidate_index = next(
            (index for index, alert in remaining if _alert_key(alert) == key), None
        )
        if candidate_index is None:
            counts["fn"] += 1
            issues.append(f"missing expected alert {key!r}")
            continue
        _, candidate = next(pair for pair in remaining if pair[0] == candidate_index)
        remaining = [pair for pair in remaining if pair[0] != candidate_index]
        if candidate == expected_alert:
            counts["tp"] += 1
        else:
            counts["fp"] += 1
            counts["fn"] += 1
            issues.append(f"alert fields differ for {key!r}")
    for _, extra in remaining:
        counts["fp"] += 1
        issues.append(f"unexpected alert {_alert_key(extra)!r}")
    return counts, issues


def _scenario_confusion(expected_positive: bool, actual_positive: bool) -> str:
    if expected_positive and actual_positive:
        return "tp"
    if expected_positive:
        return "fn"
    if actual_positive:
        return "fp"
    return "tn"


def _invalid_parameter_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    empty: list[dict[str, Any]] = []

    def add(check_id: str, invoke: Callable[[], Any]) -> None:
        try:
            invoke()
        except ValueError:
            checks.append({"check_id": check_id, "passed": True})
        except Exception as error:  # report unexpected exception types explicitly
            checks.append({"check_id": check_id, "passed": False,
                           "error": f"unexpected {type(error).__name__}"})
        else:
            checks.append({"check_id": check_id, "passed": False, "error": "invalid input accepted"})

    bad_account_values = (True, 1.5, "3", 0, -1, 101)
    bad_windows = (True, 1.5, "300", 0, -1, 86_401)
    for rule_id in ("ACCOUNT-001", "ACCOUNT-002"):
        detector = _DETECTORS[rule_id]
        for value in bad_account_values:
            add(f"{rule_id}-threshold-{type(value).__name__}-{value!s}",
                lambda detector=detector, value=value: detector(empty, threshold=value))
        for value in bad_windows:
            add(f"{rule_id}-window-{type(value).__name__}-{value!s}",
                lambda detector=detector, value=value: detector(empty, time_window_seconds=value))
    detector = _DETECTORS["ACCOUNT-003"]
    for value in bad_account_values:
        add(f"ACCOUNT-003-minimum-{type(value).__name__}-{value!s}",
            lambda detector=detector, value=value: detector(empty, minimum_failures=value))
    for value in bad_windows:
        add(f"ACCOUNT-003-window-{type(value).__name__}-{value!s}",
            lambda detector=detector, value=value: detector(empty, time_window_seconds=value))

    add("AUTH-001-invalid-threshold", lambda: detect_repeated_failed_logins(empty, threshold=True))
    add("AUTH-001-invalid-window", lambda: detect_repeated_failed_logins(empty, time_window_seconds="300"))
    add("AUTH-002-invalid-minimum", lambda: detect_multiple_account_failures(empty, minimum_accounts=2))
    add("AUTH-002-invalid-window", lambda: detect_multiple_account_failures(empty, time_window_seconds=False))
    bad_baseline = {"version": True, "accounts": deepcopy(FICTIONAL_LOGIN_BASELINES_V1["accounts"])}
    add("AUTH-003-invalid-baseline", lambda: detect_unusual_logins([], bad_baseline))
    return checks


def run_invalid_input_checks() -> dict[str, Any]:
    """Check whole-batch rejection separately from classifier metrics."""
    checks: list[dict[str, Any]] = []
    for scenario in invalid_event_scenarios():
        for rule_id in RULE_IDS:
            try:
                _run_rule(rule_id, deepcopy(scenario["events"]))
            except ValueError:
                checks.append({"check_id": f"{scenario['check_id']}:{rule_id}", "passed": True})
            except Exception as error:
                checks.append({"check_id": f"{scenario['check_id']}:{rule_id}", "passed": False,
                               "error": f"unexpected {type(error).__name__}"})
            else:
                checks.append({"check_id": f"{scenario['check_id']}:{rule_id}", "passed": False,
                               "error": "invalid batch accepted"})
    checks.extend(_invalid_parameter_checks())
    failures = [check for check in checks if not check["passed"]]
    return {"total": len(checks), "passed": len(checks) - len(failures),
            "failed": len(failures), "failures": failures}


def run_evaluation() -> dict[str, Any]:
    """Evaluate the frozen valid scenarios deterministically without persistence."""
    scenario_counts = {rule_id: {key: 0 for key in ("tp", "fp", "fn", "tn")} for rule_id in RULE_IDS}
    alert_counts = {rule_id: {key: 0 for key in ("tp", "fp", "fn")} for rule_id in RULE_IDS}
    scenario_results = []
    failures: list[str] = []
    exceptions: list[dict[str, str]] = []
    excluded_scenario_pairs = {rule_id: 0 for rule_id in RULE_IDS}
    excluded_alert_pairs = {rule_id: 0 for rule_id in RULE_IDS}
    expected_alert_total = 0
    actual_alert_total = 0

    for scenario in VALID_SCENARIOS:
        result = {"scenario_id": scenario["scenario_id"], "label": scenario["label"], "rules": {}}
        for rule_id in RULE_IDS:
            expected = deepcopy(scenario["expected_alerts"][rule_id])
            expected_alert_total += len(expected)
            error = None
            try:
                actual = _run_rule(rule_id, deepcopy(scenario["events"]))
            except Exception as exception:
                error = f"unexpected {type(exception).__name__}: {exception}"
                exception_record = {
                    "scenario_id": scenario["scenario_id"],
                    "rule_id": rule_id,
                    "error": error,
                }
                exceptions.append(exception_record)
                failures.append(f"{scenario['scenario_id']} {rule_id}: {error}")
                excluded_scenario_pairs[rule_id] += 1
                excluded_alert_pairs[rule_id] += 1
                result["rules"][rule_id] = {
                    "expected_alert_count": len(expected), "actual_alert_count": None,
                    "alert_exact_match": False, "scenario_class": None,
                    "excluded_from_metrics": True, "error": error,
                }
                continue
            actual_alert_total += len(actual)
            alert_match, mismatch = _match_alerts(expected, actual)
            for key in ("tp", "fp", "fn"):
                alert_counts[rule_id][key] += alert_match[key]
            expected_positive = bool(expected)
            actual_positive = bool(actual)
            scenario_class = _scenario_confusion(expected_positive, actual_positive)
            scenario_counts[rule_id][scenario_class] += 1
            if mismatch:
                failures.extend(f"{scenario['scenario_id']} {rule_id}: {item}" for item in mismatch)
            result["rules"][rule_id] = {
                "expected_alert_count": len(expected), "actual_alert_count": len(actual),
                "alert_exact_match": not mismatch and error is None,
                "scenario_class": scenario_class,
                "excluded_from_metrics": False,
                "error": error,
            }
        scenario_results.append(result)

    per_rule = {}
    for rule_id in RULE_IDS:
        per_rule[rule_id] = {
            "scenario_level": _metrics(**scenario_counts[rule_id]),
            "alert_level": _metrics(**alert_counts[rule_id], tn=None),
            "excluded_scenario_pairs": excluded_scenario_pairs[rule_id],
            "excluded_alert_pairs": excluded_alert_pairs[rule_id],
        }

    combined_scenario = {key: sum(scenario_counts[rule_id][key] for rule_id in RULE_IDS)
                         for key in ("tp", "fp", "fn", "tn")}
    combined_alert = {key: sum(alert_counts[rule_id][key] for rule_id in RULE_IDS)
                      for key in ("tp", "fp", "fn")}
    invalid = run_invalid_input_checks()
    return {
        "passed": not failures and not exceptions and invalid["failed"] == 0,
        "evaluation_complete": not exceptions,
        "scenario_count": len(VALID_SCENARIOS),
        "expected_alert_count": expected_alert_total,
        "actual_alert_count": actual_alert_total,
        "per_rule": per_rule,
        "overall": {
            "scenario_level": _metrics(**combined_scenario),
            "alert_level": _metrics(**combined_alert, tn=None),
        },
        "invalid_input_checks": invalid,
        "exception_count": len(exceptions),
        "exceptions": exceptions,
        "excluded_scenario_pairs": sum(excluded_scenario_pairs.values()),
        "excluded_alert_pairs": sum(excluded_alert_pairs.values()),
        "scenario_results": scenario_results,
        "failures": failures,
        "limitations": [
            "These are outcomes on authored fictional scenarios, not real-world security effectiveness metrics.",
            "Alert matching verifies structure and contributors; schema-v2 AUTH-003 metadata is not authenticated.",
            "Scenario-level true negatives describe only this deliberately selected scenario-by-rule matrix.",
        ],
    }


def format_report(report: dict[str, Any]) -> str:
    """Render stable, readable terminal output; undefined metrics show as N/A."""
    def shown(value: Any) -> str:
        return "N/A" if value is None else f"{value:.3f}"

    lines = [
        "UG iEnabler AI Shield - fictional offline evaluation",
        "No real UG/iEnabler effectiveness is measured by this report.",
        f"Scenarios: {report['scenario_count']} | expected alerts: {report['expected_alert_count']} | "
        f"actual alerts: {report['actual_alert_count']}",
        f"Evaluation completeness: {'COMPLETE' if report['evaluation_complete'] else 'INCOMPLETE'}",
        f"Unexpected detector exceptions: {report['exception_count']} | "
        f"scenario/rule pairs excluded: {report['excluded_scenario_pairs']}",
        "",
        "Scenario-level results (successfully evaluated rule-scenario pairs only):",
        "Rule        TP  FP  FN  TN  Precision  Recall  F1",
    ]
    for rule_id in RULE_IDS:
        metric = report["per_rule"][rule_id]["scenario_level"]
        lines.append(
            f"{rule_id:<11}{metric['tp']:>3}{metric['fp']:>4}{metric['fn']:>4}{metric['tn']:>4}"
            f"{shown(metric['precision']):>11}{shown(metric['recall']):>8}{shown(metric['f1']):>6}"
        )
    overall = report["overall"]["scenario_level"]
    lines.append(
        f"Overall    {overall['tp']:>3}{overall['fp']:>4}{overall['fn']:>4}{overall['tn']:>4}"
        f"{shown(overall['precision']):>11}{shown(overall['recall']):>8}{shown(overall['f1']):>6}"
    )
    lines.extend([
        "",
        "Alert-level exact-match results (successfully evaluated pairs only):",
        "Rule        TP  FP  FN  Precision  Recall  F1",
    ])
    for rule_id in RULE_IDS:
        metric = report["per_rule"][rule_id]["alert_level"]
        lines.append(
            f"{rule_id:<11}{metric['tp']:>3}{metric['fp']:>4}{metric['fn']:>4}"
            f"{shown(metric['precision']):>11}{shown(metric['recall']):>8}{shown(metric['f1']):>6}"
        )
    alert = report["overall"]["alert_level"]
    lines.extend([
        f"Overall    {alert['tp']:>3}{alert['fp']:>4}{alert['fn']:>4}"
        f"{shown(alert['precision']):>11}{shown(alert['recall']):>8}{shown(alert['f1']):>6}",
        f"Alert-level one-to-one totals: TP={alert['tp']} FP={alert['fp']} FN={alert['fn']} | "
        f"precision={shown(alert['precision'])} recall={shown(alert['recall'])} F1={shown(alert['f1'])}",
        f"Invalid-input checks: {report['invalid_input_checks']['passed']}/"
        f"{report['invalid_input_checks']['total']} rejected as expected",
        f"Evaluation status: {'PASS' if report['passed'] else 'FAIL'}",
    ])
    if report["exceptions"]:
        lines.append("Unexpected detector exceptions (these pairs are excluded from metrics):")
        lines.extend(
            f"- {item['scenario_id']} {item['rule_id']}: {item['error']}"
            for item in report["exceptions"]
        )
    if report["failures"] or report["invalid_input_checks"]["failures"]:
        lines.append("Failures:")
        lines.extend(f"- {item}" for item in report["failures"] if not any(
            item.startswith(f"{exception['scenario_id']} {exception['rule_id']}:")
            for exception in report["exceptions"]
        ))
        lines.extend(f"- {item['check_id']}: {item.get('error', 'failed')}"
                     for item in report["invalid_input_checks"]["failures"])
    return "\n".join(lines)


def main() -> int:
    report = run_evaluation()
    print(format_report(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
