"""Additional Priority 1 detectors using only the existing fictional event contract.

These detectors are deliberately isolated from the six-rule persistence/evidence
contracts until the additive downstream validation work is completed.
"""
from datetime import datetime, timedelta
from typing import Any

from app.log_parser import normalize_events


def _instant(event: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))


def _positive_int(value: Any, name: str, maximum: int = 86_400) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def _ordered(events: list[dict[str, Any]], event_type: str) -> list[dict[str, Any]]:
    return sorted((e for e in events if e["event_type"] == event_type),
                  key=lambda e: (e["timestamp"], e["event_id"]))


def detect_failed_login_then_success(
    events: Any, minimum_failures: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """AUTH-004: one alert per successful login preceded by a failure burst."""
    _positive_int(minimum_failures, "minimum_failures", 100)
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_events(events)
    failures: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(batch, "login_failed"):
        failures.setdefault(event["username"], []).append(event)
    alerts = []
    for success in _ordered(batch, "login_success"):
        end = _instant(success)
        start = end - timedelta(seconds=time_window_seconds)
        prior = [e for e in failures.get(success["username"], [])
                 if 0 < (end - _instant(e)).total_seconds() <= time_window_seconds]
        if len(prior) < minimum_failures:
            continue
        prior.sort(key=lambda e: (e["timestamp"], e["event_id"]))
        refs = [e["event_id"] for e in prior] + [success["event_id"]]
        alerts.append({
            "rule_id": "AUTH-004", "rule": "failed_login_burst_then_success",
            "username": success["username"], "count": len(prior),
            "minimum_failures": minimum_failures,
            "related_event_ids": refs,
            "detection_timestamp": success["timestamp"],
            "time_window_seconds": time_window_seconds, "severity": "medium",
            "message": "A successful fictional login followed earlier failed logins within the configured window.",
        })
    return alerts


def _best_distinct_window(
    events: list[dict[str, Any]], seconds: int, distinct_field: str,
) -> tuple[list[dict[str, Any]], datetime] | None:
    ordered = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
    endpoints = sorted({_instant(e) for e in ordered})
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [e for e in ordered if start <= _instant(e) <= endpoint]
        distinct = len({e[distinct_field] for e in members})
        candidates.append((distinct, len(members), endpoint, members))
    if not candidates:
        return None
    _, _, endpoint, members = min(candidates, key=lambda c: (-c[0], -c[1], c[2],
        tuple(e["event_id"] for e in c[3])))
    return members, endpoint


def detect_multi_account_success_fanout(
    events: Any, minimum_accounts: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """AUTH-005: successful logins to distinct accounts from one source."""
    _positive_int(minimum_accounts, "minimum_accounts", 5)
    if minimum_accounts < 2:
        raise ValueError("minimum_accounts must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_events(events)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(batch, "login_success"):
        by_source.setdefault(event["simulated_source_id"], []).append(event)
    alerts = []
    for source in sorted(by_source):
        best = _best_distinct_window(by_source[source], time_window_seconds, "username")
        if best is None:
            continue
        members, endpoint = best
        accounts = sorted({e["username"] for e in members})
        if len(accounts) < minimum_accounts:
            continue
        refs = [e["event_id"] for e in members]
        alerts.append({
            "rule_id": "AUTH-005", "rule": "multi_account_success_fanout",
            "username": accounts[0], "simulated_source_id": source,
            "distinct_account_count": len(accounts), "count": len(refs),
            "related_event_ids": refs, "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds, "severity": "medium",
            "message": "One simulated source successfully authenticated to multiple fictional accounts within the configured window.",
        })
    return alerts


def detect_single_account_source_fanout(
    events: Any, minimum_sources: int = 3, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """AUTH-006: successful logins to one account from distinct simulated sources."""
    _positive_int(minimum_sources, "minimum_sources", 3)
    if minimum_sources < 2:
        raise ValueError("minimum_sources must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(batch, "login_success"):
        by_user.setdefault(event["username"], []).append(event)
    alerts = []
    for username in sorted(by_user):
        best = _best_distinct_window(by_user[username], time_window_seconds, "simulated_source_id")
        if best is None:
            continue
        members, endpoint = best
        sources = sorted({e["simulated_source_id"] for e in members})
        if len(sources) < minimum_sources:
            continue
        refs = [e["event_id"] for e in members]
        alerts.append({
            "rule_id": "AUTH-006", "rule": "single_account_source_fanout",
            "username": username, "distinct_source_count": len(sources),
            "count": len(refs), "related_event_ids": refs,
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds, "severity": "medium",
            "message": "One fictional account successfully authenticated from multiple simulated sources within the configured window.",
        })
    return alerts


def detect_recovery_then_login(
    events: Any, time_window_seconds: int = 1800,
) -> list[dict[str, Any]]:
    """ACCOUNT-004: reset request followed by login; co-occurrence only."""
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_events(events)
    requests: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(batch, "password_reset_requested"):
        requests.setdefault(event["username"], []).append(event)
    alerts = []
    for success in _ordered(batch, "login_success"):
        end = _instant(success)
        start = end - timedelta(seconds=time_window_seconds)
        prior = [e for e in requests.get(success["username"], [])
                 if start <= _instant(e) < end]
        if not prior:
            continue
        prior.sort(key=lambda e: (e["timestamp"], e["event_id"]))
        request = prior[-1]
        alerts.append({
            "rule_id": "ACCOUNT-004", "rule": "recovery_request_then_login",
            "username": success["username"], "count": 2,
            "related_event_ids": [request["event_id"], success["event_id"]],
            "detection_timestamp": success["timestamp"],
            "time_window_seconds": time_window_seconds, "severity": "low",
            "message": "A successful fictional login followed a password-reset request; reset completion or credential use is not established.",
        })
    return alerts


def detect_multi_account_lockout_wave(
    events: Any, minimum_accounts: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """ACCOUNT-005: lock events affecting multiple accounts in one window."""
    _positive_int(minimum_accounts, "minimum_accounts", 5)
    if minimum_accounts < 2:
        raise ValueError("minimum_accounts must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_events(events)
    locks = _ordered(batch, "account_locked")
    best = _best_distinct_window(locks, time_window_seconds, "username")
    if best is None:
        return []
    members, endpoint = best
    accounts = sorted({e["username"] for e in members})
    if len(accounts) < minimum_accounts:
        return []
    refs = [e["event_id"] for e in members]
    return [{
        "rule_id": "ACCOUNT-005", "rule": "multi_account_lockout_wave",
        "username": accounts[0], "distinct_account_count": len(accounts),
        "count": len(refs), "related_event_ids": refs,
        "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": time_window_seconds, "severity": "medium",
        "message": "Multiple fictional accounts recorded lock events within the configured window.",
    }]


def detect_cross_source_recovery_fanout(
    events: Any, minimum_sources: int = 3, time_window_seconds: int = 3600,
) -> list[dict[str, Any]]:
    """ACCOUNT-006: reset requests for one account from distinct sources."""
    _positive_int(minimum_sources, "minimum_sources", 3)
    if minimum_sources < 2:
        raise ValueError("minimum_sources must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in _ordered(batch, "password_reset_requested"):
        by_user.setdefault(event["username"], []).append(event)
    alerts = []
    for username in sorted(by_user):
        best = _best_distinct_window(by_user[username], time_window_seconds, "simulated_source_id")
        if best is None:
            continue
        members, endpoint = best
        sources = sorted({e["simulated_source_id"] for e in members})
        if len(sources) < minimum_sources:
            continue
        refs = [e["event_id"] for e in members]
        alerts.append({
            "rule_id": "ACCOUNT-006", "rule": "cross_source_recovery_fanout",
            "username": username, "distinct_source_count": len(sources),
            "count": len(refs), "related_event_ids": refs,
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds, "severity": "low",
            "message": "Password-reset requests for one fictional account originated from multiple simulated sources within the configured window.",
        })
    return alerts
