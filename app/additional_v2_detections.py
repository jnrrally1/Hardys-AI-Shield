"""Session and privilege detectors for the additive fictional event-contract v2."""

from datetime import datetime, timedelta
from typing import Any

from app.event_contract_v2 import normalize_v2_events, ROLES, PRIVILEGED_ACTIONS
from app.additional_v2_contract import RULES

RESTRICTED_RESOURCE_CLASSES = frozenset({"results", "finance", "admin_console"})


def _time(event: dict[str, Any]) -> datetime:
    return datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def _positive_int(value: Any, name: str, maximum: int = 86_400) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def _alert(rule_id: str, username: str, refs: list[str], timestamp: str,
           window: int, severity: str, message: str, **extra: Any) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rule": RULES[rule_id]["name"],
        "username": username,
        "related_event_ids": refs,
        "detection_timestamp": timestamp,
        "time_window_seconds": window,
        "severity": severity,
        "message": message,
        **extra,
    }


def detect_concurrent_sessions(
    events: Any, maximum_active_sessions: int = 2,
) -> list[dict[str, Any]]:
    """SESSION-001: report when active synthetic sessions exceed the configured cap."""
    _positive_int(maximum_active_sessions, "maximum_active_sessions", 100)
    batch = normalize_v2_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in batch:
        if "session_ref" in event:
            by_user.setdefault(event["username"], []).append(event)

    alerts = []
    for username, records in sorted(by_user.items()):
        creations = [e for e in records if e["event_type"] == "session_created"]
        endings = {
            e["session_ref"]: e for e in records
            if e["event_type"] in {"session_terminated", "session_expired"}
        }
        endpoints = sorted({_time(e) for e in records})
        for endpoint in endpoints:
            active = [
                created for created in creations
                if _time(created) <= endpoint
                and (
                    created["session_ref"] not in endings
                    or _time(endings[created["session_ref"]]) > endpoint
                )
            ]
            if len(active) > maximum_active_sessions:
                refs = sorted(e["event_id"] for e in active)
                alerts.append(_alert(
                    "SESSION-001", username, refs,
                    endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), 1, "medium",
                    "The number of concurrently active fictional sessions exceeded the configured account limit.",
                    active_session_count=len(active),
                    maximum_active_sessions=maximum_active_sessions,
                ))
                break
    return alerts


def detect_expired_session_activity(events: Any) -> list[dict[str, Any]]:
    """SESSION-002: report activity strictly later than its session expiry."""
    batch = normalize_v2_events(events)
    expiry = {
        e["session_ref"]: e for e in batch if e["event_type"] == "session_expired"
    }
    alerts = []
    for activity in sorted(
        (e for e in batch if e["event_type"] == "session_activity"),
        key=lambda e: (e["timestamp"], e["event_id"]),
    ):
        ended = expiry.get(activity["session_ref"])
        if ended is None or _time(activity) <= _time(ended):
            continue
        alerts.append(_alert(
            "SESSION-002", activity["username"],
            [ended["event_id"], activity["event_id"]],
            activity["timestamp"], 1, "high",
            "Synthetic activity was recorded strictly after the referenced session expiry.",
            session_ref=activity["session_ref"],
        ))
    return alerts


def detect_session_churn(
    events: Any, minimum_sessions: int = 3, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """SESSION-003: report repeated create/terminate cycles in a bounded window."""
    _positive_int(minimum_sessions, "minimum_sessions", 100)
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v2_events(events)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] in {"session_created", "session_terminated"}:
            by_user.setdefault(event["username"], []).append(event)

    alerts = []
    for username, records in sorted(by_user.items()):
        terminals = sorted(
            (e for e in records if e["event_type"] == "session_terminated"),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        candidates = []
        created_by_ref = {
            e["session_ref"]: e for e in records if e["event_type"] == "session_created"
        }
        for endpoint_event in terminals:
            endpoint = _time(endpoint_event)
            start = endpoint - timedelta(seconds=time_window_seconds)
            members = [
                e for e in terminals
                if start <= _time(e) <= endpoint
                and start <= _time(created_by_ref[e["session_ref"]]) <= endpoint
            ]
            sessions = sorted({e["session_ref"] for e in members})
            if len(sessions) >= minimum_sessions:
                candidates.append((len(sessions), endpoint, members, sessions))
        if not candidates:
            continue
        _, endpoint, members, sessions = min(
            candidates,
            key=lambda item: (-item[0], item[1], tuple(item[3])),
        )
        created_by_ref = {
            e["session_ref"]: e for e in records if e["event_type"] == "session_created"
        }
        refs = sorted(
            [e["event_id"] for e in members]
            + [created_by_ref[session]["event_id"] for session in sessions]
        )
        alerts.append(_alert(
            "SESSION-003", username, refs,
            endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), time_window_seconds, "low",
            "Multiple fictional sessions were created and terminated within the configured window; this is a churn indicator, not proof of abuse.",
            churned_session_count=len(sessions),
            minimum_sessions=minimum_sessions,
        ))
    return alerts


def detect_denied_privilege_change_attempts(events: Any) -> list[dict[str, Any]]:
    """PRIV-001: report denied role-change attempts, never successful escalation."""
    batch = normalize_v2_events(events)
    alerts = []
    for event in sorted(
        (e for e in batch if e["event_type"] == "role_change_attempted"
         and e["authorization_decision"] == "denied"),
        key=lambda e: (e["timestamp"], e["event_id"]),
    ):
        alerts.append(_alert(
            "PRIV-001", event["target_username"], [event["event_id"]],
            event["timestamp"], 1, "medium",
            "A fictional role-change attempt was explicitly denied; no successful privilege change is implied.",
            actor_username=event["actor_username"],
            role_before=event["role_before"],
            role_requested=event["role_requested"],
            authorization_decision="denied",
        ))
    return alerts


def detect_role_change_then_restricted_access(events: Any) -> list[dict[str, Any]]:
    """PRIV-002: report a role-change event followed by allowed access to same change_ref."""
    batch = normalize_v2_events(events)
    changes = {
        e["change_ref"]: e for e in batch if e["event_type"] == "role_changed"
    }
    alerts = []
    accesses = sorted(
        (e for e in batch if e["event_type"] == "resource_accessed"
         and e["authorization_decision"] == "allowed"),
        key=lambda e: (e["timestamp"], e["event_id"]),
    )
    for access in accesses:
        change = changes.get(access["change_ref"])
        if (change is None or access["username"] != change["target_username"]
                or access["resource_class"] not in RESTRICTED_RESOURCE_CLASSES\n                or _time(access) <= _time(change)):
            continue
        alerts.append(_alert(
            "PRIV-002", access["username"],
            [change["event_id"], access["event_id"]], access["timestamp"],
            1, "medium",
            "An allowed resource access followed a recorded role change with the same synthetic change reference; causation and authorization are not established.",
            change_ref=access["change_ref"],
            role_before=change["role_before"],
            role_after=change["role_after"],
            resource_class=access["resource_class"],
        ))
    return alerts


def _validate_baseline(baseline: Any) -> dict[str, frozenset[str]]:
    if not isinstance(baseline, dict) or set(baseline) != {"baseline_version", "allowed_actions"}:
        raise ValueError("Baseline fields do not match the synthetic baseline contract")
    if type(baseline["baseline_version"]) is not int or baseline["baseline_version"] != 1:
        raise ValueError("Baseline version must be integer 1")
    actions = baseline["allowed_actions"]
    if not isinstance(actions, dict) or set(actions) != set(ROLES):
        raise ValueError("Baseline must define every documented role")
    validated = {}
    for role, values in actions.items():
        if not isinstance(values, list):
            raise ValueError("Baseline action lists must be lists")
        if any(not isinstance(value, str) or value not in PRIVILEGED_ACTIONS for value in values):
            raise ValueError("Baseline contains an unsupported privileged action")
        if len(values) != len(set(values)):
            raise ValueError("Baseline action lists must be unique")
        validated[role] = frozenset(values)
    return validated


def detect_privileged_action_anomalies(events: Any, baseline: Any) -> list[dict[str, Any]]:
    """PRIV-003: compare actions with an explicitly supplied version-1 synthetic baseline."""
    allowed = _validate_baseline(baseline)
    batch = normalize_v2_events(events)
    alerts = []
    for event in sorted(
        (e for e in batch if e["event_type"] == "privileged_action"),
        key=lambda e: (e["timestamp"], e["event_id"]),
    ):
        if event["action_code"] in allowed[event["actor_role"]]:
            continue
        alerts.append(_alert(
            "PRIV-003", event["username"], [event["event_id"]],
            event["timestamp"], 1, "medium",
            "A fictional privileged action was outside the supplied versioned role/action baseline.",
            actor_role=event["actor_role"],
            action_code=event["action_code"],
            baseline_version=1,
        ))
    return alerts
