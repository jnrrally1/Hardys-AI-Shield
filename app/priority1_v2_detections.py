"""Priority 1 session and privilege detectors for strict synthetic contract v2.

Alerts are indicators only. This module is isolated from legacy v1 storage/evidence
until the additive Priority 1 evidence integration is completed.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from app.event_contract_v2 import normalize_v2_events

RESTRICTED_RESOURCES = frozenset({"finance", "admin_console"})
ROLE_ACTION_POLICY_V1 = {
    "student": frozenset(),
    "staff": frozenset({"configuration_read"}),
    "support": frozenset({"account_unlock", "configuration_read"}),
    "administrator": frozenset({
        "role_assignment", "permission_update", "account_unlock", "configuration_read",
    }),
}


def _time(event: dict[str, Any]) -> datetime:
    return datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def _ordered(events: list[dict[str, Any]], kinds: set[str]) -> list[dict[str, Any]]:
    return sorted((event for event in events if event["event_type"] in kinds),
                  key=lambda event: (event["timestamp"], event["event_id"]))


def _positive_int(value: Any, name: str, maximum: int = 86_400) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def detect_concurrent_session_anomaly(
    events: Any, maximum_active_sessions: int = 3,
) -> list[dict[str, Any]]:
    """SESSION-001: alert when simultaneous active sessions exceed the limit."""
    _positive_int(maximum_active_sessions, "maximum_active_sessions", 100)
    batch = normalize_v2_events(events)
    active: dict[str, dict[str, str]] = {}
    peaks: dict[str, tuple[int, str, list[str]]] = {}
    for event in _ordered(batch, {"session_created", "session_terminated", "session_expired"}):
        username = event["username"]
        sessions = active.setdefault(username, {})
        ref = event["session_ref"]
        if event["event_type"] == "session_created":
            sessions[ref] = event["event_id"]
            count = len(sessions)
            previous = peaks.get(username)
            if previous is None or count > previous[0]:
                peaks[username] = (count, event["timestamp"], sorted(sessions.values()))
        else:
            sessions.pop(ref, None)
    alerts = []
    for username, (peak, timestamp, refs) in sorted(peaks.items()):
        if peak <= maximum_active_sessions:
            continue
        alerts.append({
            "rule_id": "SESSION-001", "rule": "concurrent_session_anomaly",
            "username": username, "peak_active_sessions": peak,
            "maximum_active_sessions": maximum_active_sessions,
            "related_event_ids": refs, "detection_timestamp": timestamp,
            "severity": "medium",
            "message": "The fictional account exceeded the configured simultaneous active-session limit.",
        })
    return alerts


def detect_expired_session_activity(events: Any) -> list[dict[str, Any]]:
    """SESSION-002: activity strictly later than expiry for the same session."""
    batch = normalize_v2_events(events)
    by_session: dict[str, list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] in {"session_created", "session_expired", "session_activity"}:
            by_session.setdefault(event["session_ref"], []).append(event)
    alerts = []
    for session_ref, records in sorted(by_session.items()):
        created = next(e for e in records if e["event_type"] == "session_created")
        expiries = [e for e in records if e["event_type"] == "session_expired"]
        activities = [e for e in records if e["event_type"] == "session_activity"]
        for expiry in expiries:
            later = [e for e in activities if _time(e) > _time(expiry)]
            for activity in sorted(later, key=lambda e: (e["timestamp"], e["event_id"])):
                alerts.append({
                    "rule_id": "SESSION-002", "rule": "expired_session_activity",
                    "username": activity["username"], "session_ref": session_ref,
                    "related_event_ids": [created["event_id"], expiry["event_id"], activity["event_id"]],
                    "detection_timestamp": activity["timestamp"], "severity": "high",
                    "message": "Activity was recorded after expiry for the same fictional session reference.",
                })
    return alerts


def detect_session_churn(
    events: Any, minimum_sessions: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """SESSION-003: high session-creation frequency for one fictional account."""
    _positive_int(minimum_sessions, "minimum_sessions", 100)
    if minimum_sessions < 2:
        raise ValueError("minimum_sessions must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v2_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] == "session_created":
            by_user.setdefault(event["username"], []).append(event)
    alerts = []
    for username, records in sorted(by_user.items()):
        ordered = sorted(records, key=lambda e: (e["timestamp"], e["event_id"]))
        best: tuple[int, str, list[dict[str, Any]]] | None = None
        for endpoint in ordered:
            end = _time(endpoint)
            members = [e for e in ordered if end - timedelta(seconds=time_window_seconds) <= _time(e) <= end]
            candidate = (len(members), endpoint["timestamp"], members)
            if best is None or candidate[0] > best[0] or (
                candidate[0] == best[0] and candidate[1] < best[1]
            ):
                best = candidate
        if best and best[0] >= minimum_sessions:
            alerts.append({
                "rule_id": "SESSION-003", "rule": "session_churn_anomaly",
                "username": username, "count": best[0],
                "minimum_sessions": minimum_sessions,
                "related_event_ids": [e["event_id"] for e in best[2]],
                "detection_timestamp": best[1],
                "time_window_seconds": time_window_seconds, "severity": "low",
                "message": "The fictional account created an unusually high number of sessions within the configured window.",
            })
    return alerts


def detect_unauthorized_role_change_attempts(events: Any) -> list[dict[str, Any]]:
    """PRIV-001: explicitly denied role-change attempts."""
    batch = normalize_v2_events(events)
    alerts = []
    for event in _ordered(batch, {"role_change_attempted"}):
        if event["authorization_decision"] != "denied":
            continue
        alerts.append({
            "rule_id": "PRIV-001", "rule": "unauthorized_role_change_attempt",
            "username": event["target_username"], "actor_username": event["actor_username"],
            "role_before": event["role_before"], "role_requested": event["role_requested"],
            "related_event_ids": [event["event_id"]],
            "detection_timestamp": event["timestamp"], "severity": "medium",
            "message": "A synthetic role-change request was explicitly denied; no successful privilege change is inferred.",
        })
    return alerts


def detect_role_change_then_restricted_access(
    events: Any, time_window_seconds: int = 1800,
) -> list[dict[str, Any]]:
    """PRIV-002: restricted access after a recorded role change, linked by change_ref."""
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v2_events(events)
    changes = {e["change_ref"]: e for e in batch if e["event_type"] == "role_changed"}
    alerts = []
    for access in _ordered(batch, {"resource_accessed"}):
        change = changes.get(access.get("change_ref"))
        if (change is None or access["username"] != change["username"]\n                or access["resource_class"] not in RESTRICTED_RESOURCES):
            continue
        elapsed = (_time(access) - _time(change)).total_seconds()
        if 0 < elapsed <= time_window_seconds and access["authorization_decision"] == "allowed":
            alerts.append({
                "rule_id": "PRIV-002", "rule": "role_change_then_restricted_access",
                "username": access["username"], "resource_class": access["resource_class"],
                "role_before": change["role_before"], "role_after": change["role_after"],
                "related_event_ids": [change["event_id"], access["event_id"]],
                "detection_timestamp": access["timestamp"],
                "time_window_seconds": time_window_seconds, "severity": "high",
                "message": "Allowed restricted-resource access followed a recorded synthetic role change; causation is not established.",
            })
    return alerts


def detect_privileged_action_outside_baseline(events: Any) -> list[dict[str, Any]]:
    """PRIV-003: privileged action not allowed by the fixed version-1 role/action baseline."""
    batch = normalize_v2_events(events)
    alerts = []
    for event in _ordered(batch, {"privileged_action"}):
        allowed = ROLE_ACTION_POLICY_V1[event["actor_role"]]
        if event["action_code"] in allowed:
            continue
        alerts.append({
            "rule_id": "PRIV-003", "rule": "privileged_action_outside_baseline",
            "username": event["username"], "actor_role": event["actor_role"],
            "action_code": event["action_code"], "baseline_version": event["baseline_version"],
            "related_event_ids": [event["event_id"]],
            "detection_timestamp": event["timestamp"], "severity": "medium",
            "message": "A privileged action fell outside the documented synthetic role/action baseline.",
        })
    return alerts


def detect_all_priority1_v2_rules(events: Any) -> list[dict[str, Any]]:
    """Run the six additive v2 rules and return deterministic alert ordering."""
    batch = normalize_v2_events(events)
    detectors = (
        detect_concurrent_session_anomaly,
        detect_expired_session_activity,
        detect_session_churn,
        detect_unauthorized_role_change_attempts,
        detect_role_change_then_restricted_access,
        detect_privileged_action_outside_baseline,
    )
    alerts = []
    for detector in detectors:
        alerts.extend(detector(batch))
    return sorted(alerts, key=lambda a: (a["rule_id"], a["detection_timestamp"], a["username"]))
