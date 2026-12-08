"""Deterministic API-layer detectors for Priority 2, using synthetic events only."""

from datetime import datetime, timedelta
from typing import Any

from app.web_api_data_event_contract import normalize_web_api_data_events


def _instant(event: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))


def _positive_int(value: Any, name: str, maximum: int) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer from 1 through {maximum}")


def _best_count_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime] | None:
    ordered = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
    endpoints = sorted({_instant(event) for event in ordered})
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [event for event in ordered if start <= _instant(event) <= endpoint]
        candidates.append((len(members), endpoint, members))
    if not candidates:
        return None
    _, endpoint, members = min(
        candidates,
        key=lambda item: (-item[0], item[1], tuple(e["event_id"] for e in item[2])),
    )
    return members, endpoint


def _best_distinct_route_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime, int] | None:
    ordered = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
    endpoints = sorted({_instant(event) for event in ordered})
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [event for event in ordered if start <= _instant(event) <= endpoint]
        distinct_routes = len({event["route_template_id"] for event in members})
        candidates.append((distinct_routes, len(members), endpoint, members))
    if not candidates:
        return None
    distinct, _, endpoint, members = min(
        candidates,
        key=lambda item: (
            -item[0], -item[1], item[2],
            tuple(event["event_id"] for event in item[3]),
        ),
    )
    return members, endpoint, distinct


def _count_alert(
    rule_id: str,
    rule: str,
    client_ref: str,
    members: list[dict[str, Any]],
    endpoint: datetime,
    seconds: int,
    threshold: int,
    message: str,
    severity: str = "medium",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rule": rule,
        "client_ref": client_ref,
        "count": len(members),
        "minimum_count": threshold,
        "related_event_ids": [event["event_id"] for event in members],
        "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": seconds,
        "severity": severity,
        "message": message,
    }


def _distinct_alert(
    rule_id: str,
    rule: str,
    client_ref: str,
    members: list[dict[str, Any]],
    endpoint: datetime,
    distinct_routes: int,
    seconds: int,
    threshold: int,
    message: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rule": rule,
        "client_ref": client_ref,
        "count": len(members),
        "distinct_route_count": distinct_routes,
        "minimum_routes": threshold,
        "related_event_ids": [event["event_id"] for event in members],
        "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": seconds,
        "severity": "medium",
        "message": message,
    }


def _by_client(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        grouped.setdefault(event["client_ref"], []).append(event)
    return grouped


def detect_api_endpoint_enumeration(
    events: Any, minimum_routes: int = 8, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-001: one synthetic API client touches many distinct route templates."""
    _positive_int(minimum_routes, "minimum_routes", 20)
    if minimum_routes < 2:
        raise ValueError("minimum_routes must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    api_events = [e for e in batch if e["event_type"] == "api_request_observed"]
    alerts = []
    for client_ref, members in sorted(_by_client(api_events).items()):
        best = _best_distinct_route_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, distinct = best
        if distinct >= minimum_routes:
            alerts.append(_distinct_alert(
                "API-001", "api_endpoint_enumeration", client_ref, selected,
                endpoint, distinct, time_window_seconds, minimum_routes,
                "One synthetic API client touched many distinct route templates within the configured window.",
            ))
    return alerts


def detect_api_rate_limit_repetition(
    events: Any, minimum_limited: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-002: repeated explicit rate-limit decisions for one synthetic client."""
    _positive_int(minimum_limited, "minimum_limited", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    limited = [
        e for e in batch
        if e["event_type"] == "api_request_observed"
        and e["rate_limit_result"] == "limited"
    ]
    alerts = []
    for client_ref, members in sorted(_by_client(limited).items()):
        best = _best_count_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint = best
        if len(selected) >= minimum_limited:
            alerts.append(_count_alert(
                "API-002", "api_rate_limit_repetition", client_ref, selected,
                endpoint, time_window_seconds, minimum_limited,
                "One synthetic API client received repeated explicit rate-limit decisions.",
                severity="low",
            ))
    return alerts


def detect_api_authorization_denial_fanout(
    events: Any, minimum_routes: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-003: denied authorization decisions span many routes for one client."""
    _positive_int(minimum_routes, "minimum_routes", 20)
    if minimum_routes < 2:
        raise ValueError("minimum_routes must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    denied = [
        e for e in batch
        if e["event_type"] == "api_request_observed"
        and e["authz_result"] == "denied"
    ]
    alerts = []
    for client_ref, members in sorted(_by_client(denied).items()):
        best = _best_distinct_route_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, distinct = best
        if distinct >= minimum_routes:
            alerts.append(_distinct_alert(
                "API-003", "api_authorization_denial_fanout", client_ref, selected,
                endpoint, distinct, time_window_seconds, minimum_routes,
                "One synthetic API client received denied authorization decisions across multiple route templates.",
            ))
    return alerts


def detect_api_failed_authentication_burst(
    events: Any, minimum_failures: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-004: repeated explicit failed-authentication outcomes for one client."""
    _positive_int(minimum_failures, "minimum_failures", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    failures = [
        e for e in batch
        if e["event_type"] == "api_request_observed"
        and e["authn_result"] == "failed"
    ]
    alerts = []
    for client_ref, members in sorted(_by_client(failures).items()):
        best = _best_count_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint = best
        if len(selected) >= minimum_failures:
            alerts.append(_count_alert(
                "API-004", "api_failed_authentication_burst", client_ref, selected,
                endpoint, time_window_seconds, minimum_failures,
                "One synthetic API client recorded repeated failed-authentication outcomes.",
            ))
    return alerts
