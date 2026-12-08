"""Priority 3 INFRA detector batch (INFRA-001..005), synthetic events only."""
from datetime import datetime, timedelta
from typing import Any

from app.event_contract_v4 import normalize_v4_events


def _time(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def _stamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _positive_int(value, name, maximum=86400):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}")


def _ordered(events, kinds):
    return sorted((e for e in events if e["event_type"] in kinds),
                  key=lambda e: (e["timestamp"], e["event_id"]))


def detect_missing_service_heartbeat(events: Any):
    """INFRA-001: expected heartbeat with no observation in its inclusive grace window."""
    batch = normalize_v4_events(events)
    expected = _ordered(batch, {"service_heartbeat_expected"})
    observed = _ordered(batch, {"service_heartbeat_observed"})
    alerts = []
    for item in expected:
        start = _time(item["expected_at"])
        end = start + timedelta(seconds=item["grace_seconds"])
        received = any(
            e["service_ref"] == item["service_ref"] and start <= _time(e["timestamp"]) <= end
            for e in observed
        )
        if not received:
            alerts.append({
                "rule_id": "INFRA-001", "service_ref": item["service_ref"], "count": 1,
                "grace_seconds": item["grace_seconds"], "related_event_ids": [item["event_id"]],
                "detection_timestamp": _stamp(end), "severity": "medium",
                "message": "An expected fictional service heartbeat was not observed within its configured grace period.",
            })
    return alerts


def detect_repeated_service_health_failures(events: Any, minimum_failures: int = 3,
                                            time_window_seconds: int = 300):
    """INFRA-002: consecutive unhealthy/unavailable service observations."""
    _positive_int(minimum_failures, "minimum_failures", 100)
    if minimum_failures < 2:
        raise ValueError("minimum_failures must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_service = {}
    for e in _ordered(batch, {"service_health_observed"}):
        by_service.setdefault(e["service_ref"], []).append(e)
    alerts = []
    for service_ref, rows in sorted(by_service.items()):
        run = []
        for e in rows:
            if e["health_state"] in {"unhealthy", "unavailable"}:
                run.append(e)
                while run and (_time(e) - _time(run[0])).total_seconds() > time_window_seconds:
                    run.pop(0)
                if len(run) >= minimum_failures:
                    alerts.append({
                        "rule_id": "INFRA-002", "service_ref": service_ref,
                        "count": len(run), "minimum_failures": minimum_failures,
                        "time_window_seconds": time_window_seconds,
                        "related_event_ids": [x["event_id"] for x in run],
                        "detection_timestamp": e["timestamp"], "severity": "high",
                        "message": "Consecutive fictional service health observations reported unhealthy or unavailable state.",
                    })
                    break
            else:
                run = []
    return alerts


def detect_sustained_resource_pressure(events: Any, threshold_percent: float = 90.0,
                                       minimum_duration_seconds: int = 300):
    """INFRA-003: sustained utilization above a configured percentage."""
    if type(threshold_percent) not in (int, float) or not 1 <= threshold_percent <= 100:
        raise ValueError("threshold_percent must be between 1 and 100")
    _positive_int(minimum_duration_seconds, "minimum_duration_seconds", 86400)
    batch = normalize_v4_events(events)
    by_key = {}
    for e in _ordered(batch, {"resource_pressure_observed"}):
        if e["utilization_percent"] > threshold_percent:
            by_key.setdefault((e["service_ref"], e["resource_kind"]), []).append(e)
    alerts = []
    for (service_ref, resource_kind), rows in sorted(by_key.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds()
                       <= minimum_duration_seconds]
            if len(members) >= 2 and (end_time - _time(members[0]["timestamp"])).total_seconds() >= minimum_duration_seconds:
                alerts.append({
                    "rule_id": "INFRA-003", "service_ref": service_ref,
                    "resource_kind": resource_kind, "count": len(members),
                    "threshold_percent": float(threshold_percent),
                    "minimum_duration_seconds": minimum_duration_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "high",
                    "message": "Synthetic resource utilization remained above the configured threshold for the required duration.",
                })
                break
    return alerts


def detect_service_restart_churn(events: Any, minimum_restarts: int = 4,
                                 time_window_seconds: int = 600):
    """INFRA-004: repeated restart observations for one fictional service."""
    _positive_int(minimum_restarts, "minimum_restarts", 100)
    if minimum_restarts < 2:
        raise ValueError("minimum_restarts must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_service = {}
    for e in _ordered(batch, {"service_restart_observed"}):
        by_service.setdefault(e["service_ref"], []).append(e)
    alerts = []
    for service_ref, rows in sorted(by_service.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds()
                       <= time_window_seconds]
            if len(members) >= minimum_restarts:
                alerts.append({
                    "rule_id": "INFRA-004", "service_ref": service_ref,
                    "count": len(members), "minimum_restarts": minimum_restarts,
                    "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "medium",
                    "message": "A fictional service restarted repeatedly within the configured observation window.",
                })
                break
    return alerts


def detect_dependency_state_inconsistency(events: Any):
    """INFRA-005: service healthy while an explicitly observed dependency is unavailable."""
    batch = normalize_v4_events(events)
    alerts = []
    for e in _ordered(batch, {"dependency_health_observed"}):
        if e["service_state"] == "healthy" and e["dependency_state"] in {"unhealthy", "unavailable"}:
            alerts.append({
                "rule_id": "INFRA-005", "service_ref": e["service_ref"],
                "dependency_ref": e["dependency_ref"], "count": 1,
                "related_event_ids": [e["event_id"]],
                "detection_timestamp": e["timestamp"], "severity": "medium",
                "message": "A fictional service was marked healthy while its declared dependency was unhealthy or unavailable.",
            })
    return alerts


def detect_priority3_infrastructure_rules(events: Any):
    """Run INFRA-001..005 in stable deterministic order."""
    batch = normalize_v4_events(events)
    alerts = (
        detect_missing_service_heartbeat(batch)
        + detect_repeated_service_health_failures(batch)
        + detect_sustained_resource_pressure(batch)
        + detect_service_restart_churn(batch)
        + detect_dependency_state_inconsistency(batch)
    )
    return sorted(alerts, key=lambda a: (a["rule_id"], a["detection_timestamp"],
                                         a.get("service_ref", ""), tuple(a["related_event_ids"])))
