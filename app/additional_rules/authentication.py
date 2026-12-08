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


def detect_login_outcome_oscillation(
    events: Any, minimum_transitions: int = 4, time_window_seconds: int = 1800,
) -> list[dict[str, Any]]:
    """AUTH-007: repeated login success/failure outcome transitions.

    Transitions are counted only between events with strictly increasing
    timestamps. Same-timestamp event order is not treated as evidence of sequence.
    """
    _positive_int(minimum_transitions, "minimum_transitions", minimum=1, maximum=99)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] in {"login_failed", "login_success"}:
            by_user.setdefault(event["username"], []).append(event)

    alerts = []
    window = timedelta(seconds=time_window_seconds)
    for username in sorted(by_user):
        records = sorted(by_user[username], key=lambda e: (e["timestamp"], e["event_id"]))
        best: tuple[int, datetime, list[dict[str, Any]]] | None = None
        for endpoint_event in records:
            endpoint = _instant(endpoint_event["timestamp"])
            selected = [e for e in records
                        if endpoint - window <= _instant(e["timestamp"]) <= endpoint]
            transitions = 0
            previous = None
            by_timestamp: dict[datetime, set[str]] = {}
            for current in selected:
                by_timestamp.setdefault(_instant(current["timestamp"]), set()).add(current["event_type"])
            for current_time in sorted(by_timestamp):
                outcomes = by_timestamp[current_time]
                # A mixed outcome at one timestamp has no defensible order. Reset
                # the sequence rather than selecting an arbitrary event-ID winner.
                if len(outcomes) != 1:
                    previous = None
                    continue
                outcome = next(iter(outcomes))
                if previous is not None and outcome != previous:
                    transitions += 1
                previous = outcome
            candidate = (transitions, endpoint, selected)
            if (best is None or transitions > best[0]
                    or (transitions == best[0] and endpoint < best[1])):
                best = candidate
        if best is None or best[0] < minimum_transitions:
            continue
        message = (
            f"{username} recorded {best[0]} login outcome transitions within "
            f"{time_window_seconds} seconds; review the sequence."
        )
        alerts.append(_alert(
            "AUTH-007", "login_outcome_oscillation", {"username": username},
            best[2], best[1], time_window_seconds, "minimum_transitions",
            minimum_transitions, best[0], "low", message,
        ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["username"]))


def detect_reset_requests_followed_by_success(
    events: Any, minimum_requests: int = 2, time_window_seconds: int = 3600,
) -> list[dict[str, Any]]:
    """ACCOUNT-004: reset-request activity preceding a successful login.

    A request is not evidence that a password reset completed. The finding
    describes sequence/co-occurrence only.
    """
    _positive_int(minimum_requests, "minimum_requests", minimum=2, maximum=100)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] in {"password_reset_requested", "login_success"}:
            by_user.setdefault(event["username"], []).append(event)

    alerts = []
    window = timedelta(seconds=time_window_seconds)
    for username in sorted(by_user):
        requests = [e for e in by_user[username]
                    if e["event_type"] == "password_reset_requested"]
        successes = [e for e in by_user[username] if e["event_type"] == "login_success"]
        for success in sorted(successes, key=lambda e: (e["timestamp"], e["event_id"])):
            endpoint = _instant(success["timestamp"])
            start = endpoint - window
            prior = [e for e in requests if start <= _instant(e["timestamp"]) < endpoint]
            if len(prior) < minimum_requests:
                continue
            message = (
                f"{username} recorded a successful login after {len(prior)} password-reset "
                f"requests within {time_window_seconds} seconds; request completion is unknown."
            )
            alerts.append(_alert(
                "ACCOUNT-004", "reset_requests_followed_by_success",
                {"username": username}, prior + [success], endpoint,
                time_window_seconds, "minimum_reset_requests", minimum_requests,
                len(prior), "low", message,
            ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["username"], a["related_event_ids"][-1]))


def detect_multi_account_lockout_cluster(
    events: Any, minimum_accounts: int = 3, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """ACCOUNT-005: multiple distinct accounts recorded locked from one source."""
    _positive_int(minimum_accounts, "minimum_accounts", minimum=2, maximum=100)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] == "account_locked":
            by_source.setdefault(event["simulated_source_id"], []).append(event)

    alerts = []
    for source in sorted(by_source):
        best = _best_distinct_window(by_source[source], time_window_seconds,
                                     "username", minimum_accounts)
        if best is None:
            continue
        endpoint, contributors, distinct = best
        if distinct < minimum_accounts:
            continue
        message = (
            f"{distinct} distinct fictional accounts were recorded as locked from one "
            f"simulated source within {time_window_seconds} seconds; review the cluster."
        )
        alerts.append(_alert(
            "ACCOUNT-005", "multi_account_lockout_cluster",
            {"simulated_source_id": source}, contributors, endpoint,
            time_window_seconds, "minimum_distinct_accounts", minimum_accounts,
            distinct, "medium", message,
        ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["simulated_source_id"]))


def detect_multi_account_reset_request_fanout(
    events: Any, minimum_accounts: int = 3, time_window_seconds: int = 3600,
) -> list[dict[str, Any]]:
    """ACCOUNT-006: reset requests for multiple accounts from one source."""
    _positive_int(minimum_accounts, "minimum_accounts", minimum=2, maximum=100)
    _positive_int(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in validated:
        if event["event_type"] == "password_reset_requested":
            by_source.setdefault(event["simulated_source_id"], []).append(event)

    alerts = []
    for source in sorted(by_source):
        best = _best_distinct_window(by_source[source], time_window_seconds,
                                     "username", minimum_accounts)
        if best is None:
            continue
        endpoint, contributors, distinct = best
        if distinct < minimum_accounts:
            continue
        message = (
            f"{distinct} distinct fictional accounts recorded password-reset requests "
            f"from one simulated source within {time_window_seconds} seconds; review the pattern."
        )
        alerts.append(_alert(
            "ACCOUNT-006", "multi_account_reset_request_fanout",
            {"simulated_source_id": source}, contributors, endpoint,
            time_window_seconds, "minimum_distinct_accounts", minimum_accounts,
            distinct, "low", message,
        ))
    return sorted(alerts, key=lambda a: (a["detection_timestamp"], a["simulated_source_id"]))
