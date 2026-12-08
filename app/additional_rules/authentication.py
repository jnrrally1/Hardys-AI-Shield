"""Additional authentication detections, isolated from the legacy six-rule engine.

These functions accept only the existing fictional event contract. They return
new-rule projections and do not write to schema-v2/v3/v4 stores.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from app.log_parser import normalize_events


def _positive_int(value: Any, name: str, *, minimum: int = 1, maximum: int = 86400) -> None:
    if type(value) is not int or value < minimum or value > maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _alert(rule_id: str, rule_name: str, scope: dict[str, str],
           contributors: list[dict[str, Any]], detection_time: datetime,
           window_seconds: int, threshold_name: str, threshold: int,
           observed: int, severity: str, explanation: str) -> dict[str, Any]:
    ordered = sorted(contributors, key=lambda item: (item["timestamp"], item["event_id"]))
    ids = [item["event_id"] for item in ordered]
    return {
        "rule_id": rule_id, "rule": rule_name, **scope,
        "count": len(ids), "related_event_ids": ids,
        "detection_timestamp": detection_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": window_seconds, "threshold": threshold,
        "threshold_name": threshold_name, "observed_value": observed,
        "severity": severity, "description": explanation, "message": explanation,
    }


def detect_failure_burst_followed_by_success(
    events: Any, threshold: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """AUTH-004: a successful login after a same-account failure burst.

    Failed events must be strictly earlier than the success and within the
    inclusive lower time boundary. One finding is emitted per qualifying success.
    """
    _positive_int(threshold, "threshold", minimum=2, maximum=100)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] in {"login_failed", "login_success"}:
            by_user.setdefault(event["username"], []).append(event)

    alerts = []
    window = timedelta(seconds=time_window_seconds)
    for username in sorted(by_user):
        records = by_user[username]
        failures = [e for e in records if e["event_type"] == "login_failed"]
        successes = [e for e in records if e["event_type"] == "login_success"]
        for success in sorted(successes, key=lambda e: (e["timestamp"], e["event_id"])):
            endpoint = _instant(success["timestamp"])
            start = endpoint - window
            prior = [e for e in failures if start <= _instant(e["timestamp"]) < endpoint]
            if len(prior) < threshold:
                continue
            message = (
                f"A successful login followed {len(prior)} failed login attempts "
                f"for {username} within {time_window_seconds} seconds; review the sequence."
            )
            alerts.append(_alert(
                "AUTH-004", "failure_burst_followed_by_success",
                {"username": username}, prior + [success], endpoint,
                time_window_seconds, "minimum_prior_failures", threshold,
                len(prior), "medium", message,
            ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["username"], a["related_event_ids"][-1]))


def _best_distinct_window(
    records: list[dict[str, Any]], window_seconds: int, identity_field: str,
    minimum_distinct: int,
) -> tuple[datetime, list[dict[str, Any]], int] | None:
    window = timedelta(seconds=window_seconds)
    endpoints = sorted({_instant(e["timestamp"]) for e in records})
    best: tuple[datetime, list[dict[str, Any]], int] | None = None
    for endpoint in endpoints:
        start = endpoint - window
        selected = [e for e in records if start <= _instant(e["timestamp"]) <= endpoint]
        distinct = len({e[identity_field] for e in selected})
        if (best is None or distinct > best[2]
                or (distinct == best[2] and distinct >= minimum_distinct and endpoint < best[0])):
            best = (endpoint, selected, distinct)
    return best


def detect_multi_account_success_source_fanout(
    events: Any, minimum_accounts: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """AUTH-005: successful logins to multiple accounts from one source."""
    _positive_int(minimum_accounts, "minimum_accounts", minimum=2, maximum=100)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] == "login_success":
            by_source.setdefault(event["simulated_source_id"], []).append(event)

    alerts = []
    for source in sorted(by_source):
        best = _best_distinct_window(by_source[source], time_window_seconds, "username", minimum_accounts)
        if best is None:
            continue
        endpoint, contributors, distinct = best
        if distinct < minimum_accounts:
            continue
        message = (
            f"{distinct} distinct fictional accounts recorded successful logins from "
            f"one simulated source within {time_window_seconds} seconds; review the pattern."
        )
        alerts.append(_alert(
            "AUTH-005", "multi_account_success_source_fanout",
            {"simulated_source_id": source}, contributors, endpoint,
            time_window_seconds, "minimum_distinct_accounts", minimum_accounts,
            distinct, "medium", message,
        ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["simulated_source_id"]))


def detect_multi_source_success_account_fanout(
    events: Any, minimum_sources: int = 3, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """AUTH-006: successful logins to one account from multiple sources."""
    _positive_int(minimum_sources, "minimum_sources", minimum=2, maximum=100)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] == "login_success":
            by_user.setdefault(event["username"], []).append(event)

    alerts = []
    for username in sorted(by_user):
        best = _best_distinct_window(by_user[username], time_window_seconds,
                                     "simulated_source_id", minimum_sources)
        if best is None:
            continue
        endpoint, contributors, distinct = best
        if distinct < minimum_sources:
            continue
        message = (
            f"{username} recorded successful logins from {distinct} distinct simulated "
            f"sources within {time_window_seconds} seconds; review the pattern."
        )
        alerts.append(_alert(
            "AUTH-006", "multi_source_success_account_fanout",
            {"username": username}, contributors, endpoint,
            time_window_seconds, "minimum_distinct_sources", minimum_sources,
            distinct, "medium", message,
        ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["username"]))
