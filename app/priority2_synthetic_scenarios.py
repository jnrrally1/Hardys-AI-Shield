"""Reviewed fixed-label synthetic scenarios for the ten Priority 2 web rules.

Each rule has one isolated positive and one matched negative scenario. The
expected labels are authored from the documented rule predicates, not generated
from detector output. These scenarios deliberately scope evaluation to WEB rules;
they do not imply coverage of API or DATA rules.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.priority2_evaluation import evaluate_priority2_labeled_scenarios

_BASE = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)


def _web(number: int, **changes):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": "web_request_observed",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (_BASE + timedelta(seconds=number)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "request_ref": f"SIMREF-web{number:08d}",
        "endpoint_class": "login",
        "http_method": "POST",
        "path_class": "known",
        "pattern_codes": [],
        "origin_class": "same_site",
        "csrf_decision": "passed",
        "request_shape": "well_formed",
        "response_class": "success",
        **changes,
    }


def build_priority2_web_scenarios():
    """Return 20 independently labelled scenarios covering WEB-001 through WEB-010."""
    cases = [
        ("WEB-001", {"pattern_codes": ["sqli"]}, {"pattern_codes": []}),
        ("WEB-002", {"pattern_codes": ["xss"]}, {"pattern_codes": []}),
        ("WEB-003", {"origin_class": "cross_site", "csrf_decision": "failed"},
         {"origin_class": "cross_site", "csrf_decision": "passed"}),
        ("WEB-004", {"pattern_codes": ["path_traversal"]}, {"pattern_codes": []}),
        ("WEB-005", {"pattern_codes": ["file_inclusion"]}, {"pattern_codes": []}),
        ("WEB-006", {"pattern_codes": ["command_injection"]}, {"pattern_codes": []}),
        ("WEB-007", {"path_class": "nonexistent"}, {"path_class": "known"}),
        ("WEB-008", {"endpoint_class": "finance", "path_class": "restricted"},
         {"endpoint_class": "finance", "path_class": "known"}),
        ("WEB-009", {"endpoint_class": "results", "http_method": "POST"},
         {"endpoint_class": "results", "http_method": "GET"}),
        ("WEB-010", {"request_shape": "malformed"}, {"request_shape": "well_formed"}),
    ]
    scenarios = []
    number = 1
    for rule_id, positive_changes, negative_changes in cases:
        scenarios.append({
            "scenario_id": f"{rule_id.lower()}-positive",
            "events": [_web(number, **positive_changes)],
            "expected_rule_ids": [rule_id],
        })
        number += 1
        scenarios.append({
            "scenario_id": f"{rule_id.lower()}-negative",
            "events": [_web(number, **negative_changes)],
            "expected_rule_ids": [],
        })
        number += 1
    return scenarios


def evaluate_priority2_web_scenarios():
    """Evaluate only the web-rule subset; API/DATA coverage remains outstanding."""
    return evaluate_priority2_labeled_scenarios(
        build_priority2_web_scenarios(),
        required_rule_ids={f"WEB-{number:03d}" for number in range(1, 11)},
    )
