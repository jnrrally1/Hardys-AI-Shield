"""Deterministic data-layer detectors for Priority 2, using synthetic events only."""

from datetime import datetime, timedelta
from typing import Any

from app.web_api_data_event_contract import (
    DATA_CLASSES, ROLES, normalize_web_api_data_events,
)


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


def _best_bucket_sum_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime, int] | None:
    ordered = sorted(events, key=lambda e: (e["timestamp"], e["event_id"]))
    endpoints = sorted({_instant(event) for event in ordered})
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [event for event in ordered if start <= _instant(event) <= endpoint]
        bucket_sum = sum(event["record_count_bucket"] for event in members)
        candidates.append((bucket_sum, len(members), endpoint, members))
    if not candidates:
        return None
    total, _, endpoint, members = min(
        candidates,
        key=lambda item: (
            -item[0], -item[1], item[2],
            tuple(event["event_id"] for event in item[3]),
        ),
    )
    return members, endpoint, total


def _count_alert(
    rule_id: str, rule: str, actor_ref: str,
    members: list[dict[str, Any]], endpoint: datetime,
    seconds: int, threshold: int, message: str,
    extra: dict[str, Any] | None = None, severity: str = "medium",
) -> dict[str, Any]:
    alert = {
        "rule_id": rule_id,
        "rule": rule,
        "actor_ref": actor_ref,
        "count": len(members),
        "minimum_count": threshold,
        "related_event_ids": [event["event_id"] for event in members],
        "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": seconds,
        "severity": severity,
        "message": message,
    }
    if extra:
        alert.update(extra)
    return alert


def _bucket_alert(
    rule_id: str, rule: str, actor_ref: str, data_class: str,
    members: list[dict[str, Any]], endpoint: datetime, total: int,
    seconds: int, threshold: int, message: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rule": rule,
        "actor_ref": actor_ref,
        "data_class": data_class,
        "event_count": len(members),
        "bucketed_record_total": total,
        "minimum_bucketed_records": threshold,
        "related_event_ids": [event["event_id"] for event in members],
        "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "time_window_seconds": seconds,
        "severity": "medium",
        "message": message,
    }


def detect_bulk_read_threshold(
    events: Any, minimum_bucketed_records: int = 1000,
    time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """DATA-001: allowed read count-buckets exceed a threshold per actor and class."""
    _positive_int(minimum_bucketed_records, "minimum_bucketed_records", 10_000_000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "data_access_observed"
        and event["operation"] == "read" and event["outcome"] == "allowed"
    ]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in selected:
        key = (event["actor_ref"], event["data_class"])
        groups.setdefault(key, []).append(event)
    alerts = []
    for (actor_ref, data_class), members in sorted(groups.items()):
        best = _best_bucket_sum_window(members, time_window_seconds)
        if best is None:
            continue
        selected_members, endpoint, total = best
        if total >= minimum_bucketed_records:
            alerts.append(_bucket_alert(
                "DATA-001", "bulk_read_threshold", actor_ref, data_class,
                selected_members, endpoint, total, time_window_seconds,
                minimum_bucketed_records,
                "Allowed fictional read events exceeded the configured sum of count buckets.",
            ))
    return alerts


def detect_cross_account_denied_access(
    events: Any, minimum_attempts: int = 3,
    time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """DATA-002: repeated denied reads where actor and resource owner differ."""
    _positive_int(minimum_attempts, "minimum_attempts", 1000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "data_access_observed"
        and event["operation"] == "read" and event["outcome"] == "denied"
        and event["actor_ref"] != event["resource_owner_ref"]
    ]
    groups: dict[str, list[dict[str, Any]]] = {}
    for event in selected:
        groups.setdefault(event["actor_ref"], []).append(event)
    alerts = []
    for actor_ref, members in sorted(groups.items()):
        best = _best_count_window(members, time_window_seconds)
        if best is None:
            continue
        selected_members, endpoint = best
        if len(selected_members) >= minimum_attempts:
            owners = sorted({event["resource_owner_ref"] for event in selected_members})
            alerts.append(_count_alert(
                "DATA-002", "cross_account_denied_access", actor_ref,
                selected_members, endpoint, time_window_seconds, minimum_attempts,
                "Repeated denied reads targeted fictional accounts other than the requesting actor.",
                extra={"distinct_resource_owner_count": len(owners)},
            ))
    return alerts


def detect_unusual_export_volume(
    events: Any, minimum_bucketed_records: int = 1000,
    time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """DATA-003: allowed export count-buckets exceed a threshold per actor and class."""
    _positive_int(minimum_bucketed_records, "minimum_bucketed_records", 10_000_000)
    _positive_int(time_window_seconds, "time_window_seconds", 86_400)
    batch = normalize_web_api_data_events(events)
    selected = [
        event for event in batch
        if event["event_type"] == "data_export_observed"
        and event["outcome"] == "allowed"
    ]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in selected:
        key = (event["actor_ref"], event["data_class"])
        groups.setdefault(key, []).append(event)
    alerts = []
    for (actor_ref, data_class), members in sorted(groups.items()):
        best = _best_bucket_sum_window(members, time_window_seconds)
        if best is None:
            continue
        selected_members, endpoint, total = best
        if total >= minimum_bucketed_records:
            alerts.append(_bucket_alert(
                "DATA-003", "unusual_export_volume", actor_ref, data_class,
                selected_members, endpoint, total, time_window_seconds,
                minimum_bucketed_records,
                "Allowed fictional export events exceeded the configured sum of count buckets.",
            ))
    return alerts


def _validate_role_data_policy(policy: Any) -> dict[str, list[str]]:
    if not isinstance(policy, dict) or set(policy) != {"policy_version", "allowed_data_classes_by_role"}:
        raise ValueError("policy must contain exactly policy_version and allowed_data_classes_by_role")
    if type(policy["policy_version"]) is not int or policy["policy_version"] != 1:
        raise ValueError("policy_version must be the exact integer 1")
    mapping = policy["allowed_data_classes_by_role"]
    if not isinstance(mapping, dict) or set(mapping) != set(ROLES):
        raise ValueError("policy must define exactly the four supported synthetic roles")
    normalized: dict[str, list[str]] = {}
    for role in sorted(ROLES):
        values = mapping[role]
        if not isinstance(values, list):
            raise ValueError("Each role policy must be a list")
        if any(not isinstance(value, str) or value not in DATA_CLASSES for value in values):
            raise ValueError("Role policy contains an unsupported data class")
        if len(values) != len(set(values)):
            raise ValueError("Role policy data classes must be unique")
        normalized[role] = list(values)
    return normalized


def detect_role_data_policy_mismatch(
    events: Any, policy: Any,
) -> list[dict[str, Any]]:
    """DATA-004: allowed access conflicts with an explicit synthetic role policy."""
    allowed_by_role = _validate_role_data_policy(policy)
    batch = normalize_web_api_data_events(events)
    mismatches = [
        event for event in batch
        if event["event_type"] == "data_access_observed"
        and event["outcome"] == "allowed"
        and event["data_class"] not in allowed_by_role[event["actor_role"]]
    ]
    mismatches.sort(key=lambda event: (event["timestamp"], event["event_id"]))
    return [
        {
            "rule_id": "DATA-004",
            "rule": "role_data_policy_mismatch",
            "actor_ref": event["actor_ref"],
            "actor_role": event["actor_role"],
            "data_class": event["data_class"],
            "related_event_ids": [event["event_id"]],
            "detection_timestamp": event["timestamp"],
            "severity": "high",
            "message": "An allowed fictional data access fell outside the supplied synthetic role/data-class allowlist; this does not establish real-world disclosure.",
        }
        for event in mismatches
    ]
