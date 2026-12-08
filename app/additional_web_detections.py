"""Deterministic web-layer detectors for Priority 2, using synthetic events only."""

from datetime import datetime, timedelta
from typing import Any

from app.web_api_data_event_contract import normalize_web_api_data_events


def _instant(event: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))


def _positive_int(value: Any, name: str, maximum: int) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer from 1 through {maximum}")


def _best_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime] | None:
    """Select the strongest inclusive rolling window deterministically."""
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


def _alert(
    rule_id: str,
    rule: str,
    members: list[dict[str, Any]],
    endpoint: datetime,
    seconds: int,
    threshold: int,
    message: str,
    severity: str = "medium",
    route_template_id: str | None = None,
) -> dict[str, Any]:
    result = {
        "rule_id": rule_id,
        "rule": rule,
        "simulated_source_id": members[0]["simulated_source_id"],
        "count": len(members),
        "minimum_count": threshold,
        "related_event_ids": [event["event_id"] for event in members],
        "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": seconds,
        "severity": severity,
        "message": message,
    }
    if route_template_id is not None:
        result["route_template_id"] = route_template_id
    return result


def _group_and_detect(
    events: list[dict[str, Any]],
    group_fields: tuple[str, ...],
    seconds: int,
    threshold: int,
    make_alert: Any,
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for event in events:
        key = tuple(event[field] for field in group_fields)
        groups.setdefault(key, []).append(event)
    alerts = []
    for key in sorted(groups):
        best = _best_window(groups[key], seconds)
        if best is None:
            continue
        members, endpoint = best
        if len(members) >= threshold:
            alerts.append(make_alert(key, members, endpoint))
    return alerts


def detect_traversal_indicator_burst(
    events: Any, minimum_requests: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """WEB-001: repeated normalized traversal markers from one synthetic source."""
    _positive_int(minimum_requests, "minimum_requests", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "web_request_observed"
        and "traversal_marker" in event["indicator_codes"]
    ]

    def build(_key, members, endpoint):
        return _alert(
            "WEB-001", "traversal_indicator_burst", members, endpoint,
            time_window_seconds, minimum_requests,
            "Repeated normalized traversal markers appeared in fictional web-request events.",
        )

    return _group_and_detect(selected, ("simulated_source_id",), time_window_seconds, minimum_requests, build)


def detect_injection_indicator_burst(
    events: Any, minimum_requests: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """WEB-002: repeated requests with normalized injection markers per source and route."""
    _positive_int(minimum_requests, "minimum_requests", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "web_request_observed"
        and ({"sql_injection_marker", "script_injection_marker"} & set(event["indicator_codes"]))
    ]

    def build(key, members, endpoint):
        return _alert(
            "WEB-002", "injection_indicator_burst", members, endpoint,
            time_window_seconds, minimum_requests,
            "Repeated fictional web requests carried normalized injection indicator codes.",
            route_template_id=key[1],
        )

    return _group_and_detect(
        selected, ("simulated_source_id", "route_template_id"),
        time_window_seconds, minimum_requests, build,
    )


def detect_disallowed_method_route_attempts(
    events: Any, minimum_attempts: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """WEB-003: repeated explicit synthetic method-policy denials per source and route."""
    _positive_int(minimum_attempts, "minimum_attempts", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "web_request_observed"
        and event["method_policy_result"] == "disallowed"
    ]

    def build(key, members, endpoint):
        return _alert(
            "WEB-003", "disallowed_method_route_attempts", members, endpoint,
            time_window_seconds, minimum_attempts,
            "Repeated requests were marked disallowed by the supplied synthetic route policy.",
            route_template_id=key[1],
        )

    return _group_and_detect(
        selected, ("simulated_source_id", "route_template_id"),
        time_window_seconds, minimum_attempts, build,
    )


def detect_http_error_burst(
    events: Any, minimum_responses: int = 10, time_window_seconds: int = 120,
) -> list[dict[str, Any]]:
    """WEB-004: repeated 4xx/5xx responses per source and route template."""
    _positive_int(minimum_responses, "minimum_responses", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "web_request_observed"
        and 400 <= event["status_code"] <= 599
    ]

    def build(key, members, endpoint):
        return _alert(
            "WEB-004", "http_error_burst", members, endpoint,
            time_window_seconds, minimum_responses,
            "A burst of fictional web requests received HTTP 4xx/5xx responses.",
            severity="low", route_template_id=key[1],
        )

    return _group_and_detect(
        selected, ("simulated_source_id", "route_template_id"),
        time_window_seconds, minimum_responses, build,
    )
