"""Reviewed fixed-label synthetic scenarios for the ten Priority 2 API rules.

Each API rule has one isolated positive and one matched negative scenario.
Labels are authored from documented detector predicates, not detector output.
"""

from datetime import datetime, timedelta, timezone

from app.priority2_evaluation import evaluate_priority2_labeled_scenarios

_BASE = datetime(2026, 12, 8, 11, 0, 0, tzinfo=timezone.utc)


def _api(number, seconds=0, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "api_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (_BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "request_ref": f"SIMREF-api{number:08d}",
        "endpoint_class": "profile_read",
        "token_ref": f"SIMTOKEN-token{number:08d}",
        "target_username": "fictional_user_01",
        "actor_role": "administrator",
        "authentication_decision": "valid",
        "authorization_decision": "allowed",
        "rate_limit_decision": "within_limit",
        "parameter_profile": "expected",
        "response_class": "success",
        **changes,
    }


def build_priority2_api_scenarios():
    """Return 20 fixed-label scenarios covering API-001 through API-010."""
    cases = []

    # API-001: 20 requests from one account/source in a 60-second window.
    cases.append(("API-001",
        [_api(1000 + i, seconds=3 * i) for i in range(20)],
        [_api(1100)]))

    # API-002: five distinct endpoint classes in one 300-second window.
    endpoints = ("profile_read", "enrolment_read", "results_read", "finance_read", "account_update")
    cases.append(("API-002",
        [_api(1200 + i, seconds=60 * i, endpoint_class=endpoint)
         for i, endpoint in enumerate(endpoints)],
        [_api(1300, endpoint_class="profile_read")]))

    # API-003: five explicit denied authorization decisions in the inclusive window.
    cases.append(("API-003",
        [_api(1400 + i, seconds=75 * i, authorization_decision="denied")
         for i in range(5)],
        [_api(1500, authorization_decision="allowed")]))

    # API-004: one synthetic token reference associated with two fictional accounts.
    shared_token = "SIMTOKEN-sharedapi0001"
    cases.append(("API-004",
        [
            _api(1600, username="fictional_user_01", token_ref=shared_token),
            _api(1601, seconds=10, username="fictional_user_02", token_ref=shared_token),
        ],
        [_api(1700)]))

    # API-005: student role attempting an administrator-only endpoint.
    cases.append(("API-005",
        [_api(1800, actor_role="student", endpoint_class="admin_role",
              authorization_decision="denied")],
        [_api(1900, actor_role="administrator", endpoint_class="admin_role")]))

    # API-006: only unexpected/malformed parameter profiles are classified.
    cases.append(("API-006",
        [_api(2000, parameter_profile="unexpected")],
        [_api(2100, parameter_profile="modified")]))

    # API-007: server-error or unexpected response classification.
    cases.append(("API-007",
        [_api(2200, response_class="server_error")],
        [_api(2300, response_class="success")]))

    # API-008: one source targets three distinct fictional accounts in 300 seconds.
    cases.append(("API-008",
        [
            _api(2400, target_username="fictional_user_01"),
            _api(2401, seconds=10, target_username="fictional_user_02"),
            _api(2402, seconds=20, target_username="fictional_user_03"),
        ],
        [_api(2500, target_username="fictional_user_01")]))

    # API-009: five explicit rate-limit decisions in the inclusive 300-second window.
    cases.append(("API-009",
        [_api(2600 + i, seconds=75 * i, rate_limit_decision="limited")
         for i in range(5)],
        [_api(2700, rate_limit_decision="within_limit")]))

    # API-010: authorization allowed while authentication is missing/invalid.
    cases.append(("API-010",
        [_api(2800, authentication_decision="missing", authorization_decision="allowed")],
        [_api(2900, authentication_decision="missing", authorization_decision="denied")]))

    scenarios = []
    for rule_id, positive_events, negative_events in cases:
        scenarios.append({
            "scenario_id": f"{rule_id.lower()}-positive",
            "events": positive_events,
            "expected_rule_ids": [rule_id],
        })
        scenarios.append({
            "scenario_id": f"{rule_id.lower()}-negative",
            "events": negative_events,
            "expected_rule_ids": [],
        })
    return scenarios


def evaluate_priority2_api_scenarios():
    """Evaluate only API rules; WEB and DATA corpus coverage is tracked separately."""
    return evaluate_priority2_labeled_scenarios(
        build_priority2_api_scenarios(),
        required_rule_ids={f"API-{number:03d}" for number in range(1, 11)},
    )
