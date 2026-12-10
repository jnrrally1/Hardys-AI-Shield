"""Isolated SESSION and PRIV detectors for additive synthetic contract v2."""
from datetime import datetime
from typing import Any

from app.event_contract_v2 import normalize_v2_events, ROLES, PRIVILEGED_ACTIONS


def _time(event):
    return datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def _positive_int(value, name, maximum=86400):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def _ordered(events, kinds):
    return sorted((e for e in events if e["event_type"] in kinds),
                  key=lambda e: (e["timestamp"], e["event_id"]))


def detect_concurrent_sessions(events: Any, maximum_active_sessions: int = 3):
    """SESSION-001: alert when active sessions exceed the per-account cap."""
    _positive_int(maximum_active_sessions, "maximum_active_sessions", 100)
    batch = normalize_v2_events(events)
    by_user = {}
    for e in _ordered(batch, {"session_created", "session_terminated", "session_expired"}):
        by_user.setdefault(e["username"], []).append(e)
    alerts = []
    for username, rows in sorted(by_user.items()):
        active = {}
        for e in rows:
            ref = e["session_ref"]
            if e["event_type"] == "session_created":
                active[ref] = e
            else:
                active.pop(ref, None)
            if len(active) > maximum_active_sessions:
                alerts.append({
                    "rule_id": "SESSION-001", "username": username, "count": len(active),
                    "maximum_active_sessions": maximum_active_sessions,
                    "related_event_ids": sorted(x["event_id"] for x in active.values()),
                    "detection_timestamp": e["timestamp"], "severity": "medium",
                    "message": "Simultaneously active fictional sessions exceeded the configured limit.",
                })
                break
    return alerts


def detect_expired_session_activity(events: Any):
    """SESSION-002: activity strictly after expiry for the same synthetic session."""
    batch = normalize_v2_events(events)
    expiries, alerts = {}, []
    for e in _ordered(batch, {"session_expired", "session_activity"}):
        key = (e["username"], e["session_ref"])
        if e["event_type"] == "session_expired":
            expiries[key] = e
        else:
            expiry = expiries.get(key)
            if expiry and _time(e) > _time(expiry):
                alerts.append({
                    "rule_id": "SESSION-002", "username": e["username"],
                    "session_ref": e["session_ref"], "count": 2,
                    "related_event_ids": [expiry["event_id"], e["event_id"]],
                    "detection_timestamp": e["timestamp"], "severity": "high",
                    "message": "Synthetic session activity occurred strictly after its expiry event.",
                })
    return alerts


def detect_session_churn(events: Any, minimum_lifecycle_events: int = 6,
                         time_window_seconds: int = 300):
    """SESSION-003: excessive create/terminate event volume per account."""
    _positive_int(minimum_lifecycle_events, "minimum_lifecycle_events", 1000)
    if minimum_lifecycle_events < 2:
        raise ValueError("minimum_lifecycle_events must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v2_events(events)
    by_user = {}
    for e in _ordered(batch, {"session_created", "session_terminated"}):
        by_user.setdefault(e["username"], []).append(e)
    alerts = []
    for username, rows in sorted(by_user.items()):
        for end in rows:
            end_time = _time(end)
            members = [e for e in rows if 0 <= (end_time - _time(e)).total_seconds() <= time_window_seconds]
            if len(members) >= minimum_lifecycle_events:
                alerts.append({
                    "rule_id": "SESSION-003", "username": username, "count": len(members),
                    "minimum_lifecycle_events": minimum_lifecycle_events,
                    "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "low",
                    "message": "Fictional session lifecycle activity exceeded the configured rate threshold.",
                })
                break
    return alerts


def detect_denied_privilege_change_attempts(events: Any):
    """PRIV-001: report denied role-change attempts only."""
    batch = normalize_v2_events(events)
    return [{
        "rule_id": "PRIV-001", "username": e["username"],
        "actor_username": e["actor_username"], "target_username": e["target_username"],
        "count": 1, "related_event_ids": [e["event_id"]],
        "detection_timestamp": e["timestamp"], "severity": "medium",
        "message": "A synthetic role-change attempt was denied; no successful privilege change is inferred.",
    } for e in _ordered(batch, {"role_change_attempted"})
      if e["authorization_decision"] == "denied"]


def detect_privilege_change_then_restricted_access(events: Any, time_window_seconds: int = 600):
    """PRIV-002: correlate a linked role change and later allowed restricted access."""
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v2_events(events)
    changes = {}
    for e in _ordered(batch, {"role_changed"}):
        changes.setdefault((e["username"], e["change_ref"]), []).append(e)
    alerts = []
    for access in _ordered(batch, {"resource_accessed"}):
        if access["authorization_decision"] != "allowed" or access["resource_class"] not in {"finance", "admin_console"}:
            continue
        candidates = changes.get((access["username"], access["change_ref"]), [])
        prior = [e for e in candidates if 0 < (_time(access) - _time(e)).total_seconds() <= time_window_seconds]
        if prior:
            change = prior[-1]
            alerts.append({
                "rule_id": "PRIV-002", "username": access["username"],
                "change_ref": access["change_ref"], "count": 2,
                "related_event_ids": [change["event_id"], access["event_id"]],
                "detection_timestamp": access["timestamp"], "time_window_seconds": time_window_seconds,
                "severity": "high",
                "message": "Allowed restricted-resource access followed a linked synthetic role change; causation or policy violation is not established.",
            })
    return alerts


def detect_privileged_activity_outside_baseline(events: Any, baseline: Any):
    """PRIV-003: compare actions with an explicit, versioned synthetic baseline."""
    if not isinstance(baseline, dict) or set(baseline) != {"baseline_version", "permitted"}:
        raise ValueError("A strict synthetic privilege baseline is required")
    if type(baseline["baseline_version"]) is not int or baseline["baseline_version"] != 1:
        raise ValueError("Baseline version is unsupported")
    if not isinstance(baseline["permitted"], list) or not baseline["permitted"]:
        raise ValueError("Baseline permitted actions must be a non-empty list")
    allowed = set()
    for item in baseline["permitted"]:
        if not isinstance(item, dict) or set(item) != {"role", "action_code"}:
            raise ValueError("Baseline entry shape is invalid")
        pair = (item["role"], item["action_code"])
        if pair[0] not in ROLES or pair[1] not in PRIVILEGED_ACTIONS or pair in allowed:
            raise ValueError("Baseline entry is invalid or duplicated")
        allowed.add(pair)
    batch = normalize_v2_events(events)
    alerts = []
    for e in _ordered(batch, {"privileged_action"}):
        if e["baseline_version"] != baseline["baseline_version"]:
            raise ValueError("Event baseline version does not match supplied baseline")
        if (e["actor_role"], e["action_code"]) not in allowed:
            alerts.append({
                "rule_id": "PRIV-003", "username": e["username"],
                "actor_role": e["actor_role"], "action_code": e["action_code"],
                "baseline_version": 1, "count": 1,
                "related_event_ids": [e["event_id"]], "detection_timestamp": e["timestamp"],
                "severity": "medium",
                "message": "A synthetic privileged action was outside the explicitly supplied role/action baseline.",
            })
    return alerts


def detect_priority1_v2_rules(events: Any, privilege_baseline: Any):
    """Run the six v2 detectors in stable order."""
    batch = normalize_v2_events(events)
    alerts = (
        detect_concurrent_sessions(batch) + detect_expired_session_activity(batch)
        + detect_session_churn(batch) + detect_denied_privilege_change_attempts(batch)
        + detect_privilege_change_then_restricted_access(batch)
        + detect_privileged_activity_outside_baseline(batch, privilege_baseline)
    )
    return sorted(alerts, key=lambda a: (a["rule_id"], a["detection_timestamp"],
                                         a["username"], tuple(a["related_event_ids"])))
