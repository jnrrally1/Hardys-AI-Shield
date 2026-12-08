"""Deterministic, offline evaluation for the twelve Priority 1 additional rules.

Ground-truth labels are explicitly authored in the scenario builders and are never
inferred from detector output. Only fictional synthetic events are used.
"""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from app.additional_detections import (
    detect_failed_login_then_success, detect_multi_account_success_fanout,
    detect_single_account_source_fanout, detect_recovery_then_login,
    detect_multi_account_lockout_wave, detect_cross_source_recovery_fanout,
)
from app.additional_v2_detections import (
    detect_concurrent_sessions, detect_expired_session_activity,
    detect_session_churn, detect_denied_privilege_change_attempts,
    detect_role_change_then_restricted_access, detect_privileged_action_anomalies,
)

BASE = datetime(2026, 7, 1, 9, 0, 0, tzinfo=timezone.utc)
RULE_IDS = (
    "AUTH-004", "AUTH-005", "AUTH-006",
    "ACCOUNT-004", "ACCOUNT-005", "ACCOUNT-006",
    "SESSION-001", "SESSION-002", "SESSION-003",
    "PRIV-001", "PRIV-002", "PRIV-003",
)
V1_RULES: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "AUTH-004": detect_failed_login_then_success,
    "AUTH-005": detect_multi_account_success_fanout,
    "AUTH-006": detect_single_account_source_fanout,
    "ACCOUNT-004": detect_recovery_then_login,
    "ACCOUNT-005": detect_multi_account_lockout_wave,
    "ACCOUNT-006": detect_cross_source_recovery_fanout,
}
V2_RULES: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "SESSION-001": detect_concurrent_sessions,
    "SESSION-002": detect_expired_session_activity,
    "SESSION-003": detect_session_churn,
    "PRIV-001": detect_denied_privilege_change_attempts,
    "PRIV-002": detect_role_change_then_restricted_access,
    "PRIV-003": detect_privileged_action_anomalies,
}
SYNTHETIC_BASELINE_V1 = {
    "baseline_version": 1,
    "allowed_actions": {
        "student": ["configuration_read"],
        "staff": ["configuration_read", "account_unlock"],
        "support": ["configuration_read", "account_unlock"],
        "administrator": [
            "configuration_read", "account_unlock",
            "role_assignment", "permission_update",
        ],
    },
}


def _v1(number: int, username: str, kind: str, source: str, seconds: int) -> dict[str, Any]:
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "username": username,
        "event_type": kind,
        "simulated_source_id": source,
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


def _v2(number: int, kind: str, seconds: int, **fields: Any) -> dict[str, Any]:
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 2,
        "event_type": kind,
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        **fields,
    }


def _session(number: int, suffix: str, kind: str, seconds: int) -> dict[str, Any]:
    return _v2(number, kind, seconds, session_ref=f"SIMSESSION-{suffix}")


def _scenario(rule_id: str, positive: bool, events: list[dict[str, Any]],
              contract: str) -> dict[str, Any]:
    return {
        "scenario_id": f"{rule_id.lower().replace('-', '_')}_{'positive' if positive else 'negative'}",
        "rule_id": rule_id,
        "contract_version": contract,
        "expected_alert": positive,
        "events": events,
        "baseline": deepcopy(SYNTHETIC_BASELINE_V1) if contract == "v2" else None,
    }


def build_additional_scenarios() -> list[dict[str, Any]]:
    """Return 24 fixed scenarios: one positive and one negative per additional rule."""
    scenarios = []

    # V1 authentication and account-recovery rules.
    scenarios.append(_scenario("AUTH-004", True, [
        _v1(1, "fictional_user_01", "login_failed", "sim_src_01", 1),
        _v1(2, "fictional_user_01", "login_failed", "sim_src_01", 2),
        _v1(3, "fictional_user_01", "login_failed", "sim_src_01", 3),
        _v1(4, "fictional_user_01", "login_success", "sim_src_01", 4),
    ], "v1"))
    scenarios.append(_scenario("AUTH-004", False, [
        _v1(5, "fictional_user_01", "login_failed", "sim_src_01", 1),
        _v1(6, "fictional_user_01", "login_failed", "sim_src_01", 2),
        _v1(7, "fictional_user_01", "login_success", "sim_src_01", 3),
    ], "v1"))

    scenarios.append(_scenario("AUTH-005", True, [
        _v1(10, "fictional_user_01", "login_success", "sim_src_01", 1),
        _v1(11, "fictional_user_02", "login_success", "sim_src_01", 2),
        _v1(12, "fictional_user_03", "login_success", "sim_src_01", 3),
    ], "v1"))
    scenarios.append(_scenario("AUTH-005", False, [
        _v1(13, "fictional_user_01", "login_success", "sim_src_01", 1),
        _v1(14, "fictional_user_02", "login_success", "sim_src_01", 2),
    ], "v1"))

    scenarios.append(_scenario("AUTH-006", True, [
        _v1(20, "fictional_user_01", "login_success", "sim_src_01", 1),
        _v1(21, "fictional_user_01", "login_success", "sim_src_02", 2),
        _v1(22, "fictional_user_01", "login_success", "sim_src_03", 3),
    ], "v1"))
    scenarios.append(_scenario("AUTH-006", False, [
        _v1(23, "fictional_user_01", "login_success", "sim_src_01", 1),
        _v1(24, "fictional_user_01", "login_success", "sim_src_02", 2),
    ], "v1"))

    scenarios.append(_scenario("ACCOUNT-004", True, [
        _v1(30, "fictional_user_01", "password_reset_requested", "sim_src_01", 1),
        _v1(31, "fictional_user_01", "login_success", "sim_src_02", 1800),
    ], "v1"))
    scenarios.append(_scenario("ACCOUNT-004", False, [
        _v1(32, "fictional_user_01", "password_reset_requested", "sim_src_01", 1),
        _v1(33, "fictional_user_01", "login_success", "sim_src_02", 1802),
    ], "v1"))

    scenarios.append(_scenario("ACCOUNT-005", True, [
        _v1(40, "fictional_user_01", "account_locked", "sim_src_01", 1),
        _v1(41, "fictional_user_02", "account_locked", "sim_src_02", 2),
        _v1(42, "fictional_user_03", "account_locked", "sim_src_03", 3),
    ], "v1"))
    scenarios.append(_scenario("ACCOUNT-005", False, [
        _v1(43, "fictional_user_01", "account_locked", "sim_src_01", 1),
        _v1(44, "fictional_user_02", "account_locked", "sim_src_02", 2),
    ], "v1"))

    scenarios.append(_scenario("ACCOUNT-006", True, [
        _v1(50, "fictional_user_01", "password_reset_requested", "sim_src_01", 1),
        _v1(51, "fictional_user_01", "password_reset_requested", "sim_src_02", 2),
        _v1(52, "fictional_user_01", "password_reset_requested", "sim_src_03", 3),
    ], "v1"))
    scenarios.append(_scenario("ACCOUNT-006", False, [
        _v1(53, "fictional_user_01", "password_reset_requested", "sim_src_01", 1),
        _v1(54, "fictional_user_01", "password_reset_requested", "sim_src_02", 2),
    ], "v1"))

    # V2 session and privilege rules.
    scenarios.append(_scenario("SESSION-001", True, [
        _session(60, "active0001", "session_created", 1),
        _session(61, "active0002", "session_created", 2),
        _session(62, "active0003", "session_created", 3),
    ], "v2"))
    scenarios.append(_scenario("SESSION-001", False, [
        _session(63, "active0004", "session_created", 1),
        _session(64, "active0005", "session_created", 2),
    ], "v2"))

    scenarios.append(_scenario("SESSION-002", True, [
        _session(70, "expired001", "session_created", 1),
        _session(71, "expired001", "session_expired", 5),
        _session(72, "expired001", "session_activity", 6),
    ], "v2"))
    scenarios.append(_scenario("SESSION-002", False, [
        _session(73, "expired002", "session_created", 1),
        _session(74, "expired002", "session_activity", 4),
        _session(75, "expired002", "session_expired", 5),
    ], "v2"))

    churn_positive = []
    for base, suffix, start in ((80, "churn0001", 1), (82, "churn0002", 20), (84, "churn0003", 40)):
        churn_positive.extend([
            _session(base, suffix, "session_created", start),
            _session(base + 1, suffix, "session_terminated", start + 5),
        ])
    scenarios.append(_scenario("SESSION-003", True, churn_positive, "v2"))
    churn_negative = []
    for base, suffix, start in ((86, "churn0004", 1), (88, "churn0005", 20)):
        churn_negative.extend([
            _session(base, suffix, "session_created", start),
            _session(base + 1, suffix, "session_terminated", start + 5),
        ])
    scenarios.append(_scenario("SESSION-003", False, churn_negative, "v2"))

    denied = _v2(90, "role_change_attempted", 1, request_ref="SIMREF-request090",
                 actor_username="fictional_user_02", target_username="fictional_user_01",
                 role_before="student", role_requested="administrator",
                 authorization_decision="denied")
    allowed = _v2(91, "role_change_attempted", 1, request_ref="SIMREF-request091",
                  actor_username="fictional_user_02", target_username="fictional_user_01",
                  role_before="student", role_requested="staff",
                  authorization_decision="allowed")
    scenarios.append(_scenario("PRIV-001", True, [denied], "v2"))
    scenarios.append(_scenario("PRIV-001", False, [allowed], "v2"))

    change = _v2(100, "role_changed", 1, change_ref="SIMREF-change100",
                 actor_username="fictional_user_02", target_username="fictional_user_01",
                 role_before="student", role_after="staff")
    access = _v2(101, "resource_accessed", 2, change_ref="SIMREF-change100",
                 resource_class="results", authorization_decision="allowed")
    scenarios.append(_scenario("PRIV-002", True, [change, access], "v2"))
    change_negative = _v2(102, "role_changed", 1, change_ref="SIMREF-change102",
                          actor_username="fictional_user_02", target_username="fictional_user_01",
                          role_before="student", role_after="staff")
    access_negative = _v2(103, "resource_accessed", 1, change_ref="SIMREF-change102",
                          resource_class="results", authorization_decision="allowed")
    scenarios.append(_scenario("PRIV-002", False, [change_negative, access_negative], "v2"))

    action_bad = _v2(110, "privileged_action", 1, action_code="role_assignment",
                     actor_role="student", baseline_version=1)
    action_good = _v2(111, "privileged_action", 1, action_code="configuration_read",
                      actor_role="student", baseline_version=1)
    scenarios.append(_scenario("PRIV-003", True, [action_bad], "v2"))
    scenarios.append(_scenario("PRIV-003", False, [action_good], "v2"))

    return scenarios


def _detect(rule_id: str, events: list[dict[str, Any]], baseline: Any) -> list[dict[str, Any]]:
    if rule_id in V1_RULES:
        return V1_RULES[rule_id](events)
    detector = V2_RULES[rule_id]
    if rule_id == "SESSION-001":
        return detector(events, maximum_active_sessions=2)
    if rule_id == "SESSION-003":
        return detector(events, minimum_sessions=3, time_window_seconds=60)
    if rule_id == "PRIV-003":
        return detector(events, baseline)
    return detector(events)


def evaluate_additional_rules() -> dict[str, Any]:
    """Evaluate all twelve additional rules against fixed independent labels."""
    scenarios = build_additional_scenarios()
    per_rule = {
        rule_id: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "scenario_count": 0}
        for rule_id in RULE_IDS
    }
    results = []
    for scenario in scenarios:
        observed = bool(_detect(
            scenario["rule_id"], deepcopy(scenario["events"]), scenario["baseline"]
        ))
        expected = scenario["expected_alert"]
        metrics = per_rule[scenario["rule_id"]]
        metrics["scenario_count"] += 1
        if expected and observed:
            metrics["tp"] += 1
        elif expected and not observed:
            metrics["fn"] += 1
        elif not expected and observed:
            metrics["fp"] += 1
        else:
            metrics["tn"] += 1
        results.append({
            "scenario_id": scenario["scenario_id"],
            "rule_id": scenario["rule_id"],
            "expected_alert": expected,
            "observed_alert": observed,
            "passed": expected == observed,
        })

    summary = {}
    for rule_id, metrics in per_rule.items():
        tp, fp, tn, fn = (metrics[key] for key in ("tp", "fp", "tn", "fn"))
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        summary[rule_id] = {
            **metrics,
            "precision": precision,
            "recall": recall,
            "passed": fp == 0 and fn == 0 and metrics["scenario_count"] == 2,
        }
    return {
        "catalogue_version": 1,
        "scenario_count": len(scenarios),
        "rule_count": len(RULE_IDS),
        "passed": all(item["passed"] for item in results),
        "per_rule": summary,
        "scenario_results": results,
        "limitations": [
            "Only two fixed synthetic scenarios per rule are included: one positive and one negative.",
            "These are functional correctness checks, not representative real-world accuracy estimates.",
            "No model training, live telemetry, network access, or automated blocking is performed.",
        ],
    }
