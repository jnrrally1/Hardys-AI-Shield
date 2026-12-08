"""Independent replay verifier for Priority 1 additional-rule findings.

This verifier intentionally does not import or call app.additional_detections.
It validates fictional v1 events and re-implements the six rule semantics.
"""
import json
from datetime import datetime, timedelta
from typing import Any

from app.additional_rule_contract import (
    CONTRACT_VERSION, RULES, AdditionalRuleContractError,
    validate_additional_alert, validate_rule_configuration,
)
from app.log_parser import normalize_events

EVIDENCE_CONTRACT_VERSION = "additional-evidence-v1"


class AdditionalEvidenceError(ValueError):
    """An additional-rule evidence set failed structural or replay validation."""


def _instant(event: dict[str, Any]) -> datetime:
    return datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def _ordered(events: list[dict[str, Any]], event_type: str) -> list[dict[str, Any]]:
    return sorted(
        (event for event in events if event["event_type"] == event_type),
        key=lambda event: (event["timestamp"], event["event_id"]),
    )


def _best_window(
    events: list[dict[str, Any]], seconds: int, distinct_field: str,
) -> tuple[list[dict[str, Any]], datetime] | None:
    ordered = sorted(events, key=lambda event: (event["timestamp"], event["event_id"]))
    endpoints = sorted({_instant(event) for event in ordered})
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [
            event for event in ordered
            if start <= _instant(event) <= endpoint
        ]
        distinct = len({event[distinct_field] for event in members})
        candidates.append((
            distinct, len(members), endpoint, members,
            tuple(event["event_id"] for event in members),
        ))
    if not candidates:
        return None
    _, _, endpoint, members, _ = min(
        candidates,
        key=lambda item: (-item[0], -item[1], item[2], item[4]),
    )
    return members, endpoint


def _record(
    rule_id: str, username: str, count: int, refs: list[str],
    timestamp: str, window: int, **extra: Any,
) -> dict[str, Any]:
    spec = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "rule": spec["name"],
        "username": username,
        "count": count,
        "related_event_ids": refs,
        "detection_timestamp": timestamp,
        "time_window_seconds": window,
        "severity": spec["severity"],
        **extra,
    }


def _replay(events: list[dict[str, Any]], config: dict[str, dict[str, int]]) -> list[dict[str, Any]]:
    expected: list[dict[str, Any]] = []

    failures_by_user: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(events, "login_failed"):
        failures_by_user.setdefault(event["username"], []).append(event)
    for success in _ordered(events, "login_success"):
        end = _instant(success)
        prior = [
            event for event in failures_by_user.get(success["username"], [])
            if 0 < (end - _instant(event)).total_seconds()
            <= config["AUTH-004"]["time_window_seconds"]
        ]
        if len(prior) >= config["AUTH-004"]["minimum_failures"]:
            prior.sort(key=lambda event: (event["timestamp"], event["event_id"]))
            expected.append(_record(
                "AUTH-004", success["username"], len(prior),
                [event["event_id"] for event in prior] + [success["event_id"]],
                success["timestamp"], config["AUTH-004"]["time_window_seconds"],
                minimum_failures=config["AUTH-004"]["minimum_failures"],
            ))

    success_by_source: dict[str, list[dict[str, Any]]] = {}
    success_by_user: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(events, "login_success"):
        success_by_source.setdefault(event["simulated_source_id"], []).append(event)
        success_by_user.setdefault(event["username"], []).append(event)
    cfg = config["AUTH-005"]
    for source in sorted(success_by_source):
        best = _best_window(success_by_source[source], cfg["time_window_seconds"], "username")
        if best is None:
            continue
        members, endpoint = best
        accounts = sorted({event["username"] for event in members})
        if len(accounts) >= cfg["minimum_accounts"]:
            expected.append(_record(
                "AUTH-005", accounts[0], len(members),
                [event["event_id"] for event in members],
                endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), cfg["time_window_seconds"],
                simulated_source_id=source, distinct_account_count=len(accounts),
            ))

    cfg = config["AUTH-006"]
    for username in sorted(success_by_user):
        best = _best_window(
            success_by_user[username], cfg["time_window_seconds"], "simulated_source_id"
        )
        if best is None:
            continue
        members, endpoint = best
        sources = sorted({event["simulated_source_id"] for event in members})
        if len(sources) >= cfg["minimum_sources"]:
            expected.append(_record(
                "AUTH-006", username, len(members),
                [event["event_id"] for event in members],
                endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), cfg["time_window_seconds"],
                distinct_source_count=len(sources),
            ))

    requests_by_user: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(events, "password_reset_requested"):
        requests_by_user.setdefault(event["username"], []).append(event)
    cfg = config["ACCOUNT-004"]
    for success in _ordered(events, "login_success"):
        end = _instant(success)
        prior = [
            event for event in requests_by_user.get(success["username"], [])
            if 0 < (end - _instant(event)).total_seconds() <= cfg["time_window_seconds"]
        ]
        if prior:
            request = max(prior, key=lambda event: (event["timestamp"], event["event_id"]))
            expected.append(_record(
                "ACCOUNT-004", success["username"], 2,
                [request["event_id"], success["event_id"]],
                success["timestamp"], cfg["time_window_seconds"],
            ))

    cfg = config["ACCOUNT-005"]
    best = _best_window(_ordered(events, "account_locked"), cfg["time_window_seconds"], "username")
    if best is not None:
        members, endpoint = best
        accounts = sorted({event["username"] for event in members})
        if len(accounts) >= cfg["minimum_accounts"]:
            expected.append(_record(
                "ACCOUNT-005", accounts[0], len(members),
                [event["event_id"] for event in members],
                endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), cfg["time_window_seconds"],
                distinct_account_count=len(accounts),
            ))

    cfg = config["ACCOUNT-006"]
    for username, requests in sorted(requests_by_user.items()):
        best = _best_window(requests, cfg["time_window_seconds"], "simulated_source_id")
        if best is None:
            continue
        members, endpoint = best
        sources = sorted({event["simulated_source_id"] for event in members})
        if len(sources) >= cfg["minimum_sources"]:
            expected.append(_record(
                "ACCOUNT-006", username, len(members),
                [event["event_id"] for event in members],
                endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), cfg["time_window_seconds"],
                distinct_source_count=len(sources),
            ))

    return expected


def _projection(alert: dict[str, Any]) -> str:
    fields = (
        "rule_id", "rule", "username", "count", "minimum_failures",
        "related_event_ids", "detection_timestamp", "time_window_seconds",
        "severity", "simulated_source_id", "distinct_account_count",
        "distinct_source_count",
    )
    return json.dumps(
        {field: alert[field] for field in fields if field in alert},
        sort_keys=True, separators=(",", ":"),
    )


def verify_additional_alerts(
    events: Any, configuration: Any, alerts: Any,
) -> dict[str, Any]:
    """Verify the complete alert list by independent replay over the full event batch."""
    try:
        normalized = normalize_events(events)
        if not isinstance(configuration, dict) or set(configuration) != set(RULES):
            raise AdditionalEvidenceError("Complete additional-rule configuration is required")
        validated_config = {
            rule_id: validate_rule_configuration(rule_id, configuration[rule_id])
            for rule_id in RULES
        }
        if not isinstance(alerts, list):
            raise AdditionalEvidenceError("Alerts must be a list")
        supplied = []
        for alert in alerts:
            if not isinstance(alert, dict):
                raise AdditionalEvidenceError("Alert record is invalid")
            rule_id = alert.get("rule_id")
            validate_additional_alert(rule_id, alert)
            supplied.append(_projection(alert))
        expected = _replay(normalized, validated_config)
        if sorted(supplied) != sorted(_projection(alert) for alert in expected):
            raise AdditionalEvidenceError("Additional-rule evidence does not match independent replay")
        return {
            "contract_version": EVIDENCE_CONTRACT_VERSION,
            "rule_contract_version": CONTRACT_VERSION,
            "verified": True,
            "verified_alert_count": len(expected),
            "verified_alerts": expected,
            "limitations": [
                "Replay verifies consistency with the supplied fictional event batch and configuration only.",
                "It does not authenticate event origin, configuration provenance, or real-world compromise.",
            ],
        }
    except AdditionalEvidenceError:
        raise
    except (ValueError, TypeError, KeyError):
        raise AdditionalEvidenceError("Additional-rule evidence is invalid") from None
