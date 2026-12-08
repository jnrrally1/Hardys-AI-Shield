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
                while run and (_time(e["timestamp"]) - _time(run[0]["timestamp"])).total_seconds() > time_window_seconds:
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


def detect_elevated_service_latency(events: Any, threshold_ms: int = 2000,
                                    minimum_observations: int = 5,
                                    time_window_seconds: int = 300):
    """AVAIL-001: repeated latency observations above a supplied threshold."""
    _positive_int(threshold_ms, "threshold_ms", 600000)
    _positive_int(minimum_observations, "minimum_observations", 1000)
    if minimum_observations < 2:
        raise ValueError("minimum_observations must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_service = {}
    for e in _ordered(batch, {"service_latency_observed"}):
        if e["latency_ms"] > threshold_ms:
            by_service.setdefault(e["service_ref"], []).append(e)
    alerts = []
    for service_ref, rows in sorted(by_service.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= time_window_seconds]
            if len(members) >= minimum_observations:
                alerts.append({
                    "rule_id": "AVAIL-001", "service_ref": service_ref,
                    "count": len(members), "threshold_ms": threshold_ms,
                    "minimum_observations": minimum_observations,
                    "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "medium",
                    "message": "Repeated fictional service latency observations exceeded the configured threshold.",
                })
                break
    return alerts


def detect_error_rate_spike(events: Any, minimum_requests: int = 20,
                            minimum_error_ratio: float = 0.20,
                            time_window_seconds: int = 300):
    """AVAIL-002: aggregate synthetic failed/total request ratio."""
    _positive_int(minimum_requests, "minimum_requests", 1_000_000)
    if type(minimum_error_ratio) not in (int, float) or not 0 < minimum_error_ratio <= 1:
        raise ValueError("minimum_error_ratio must be between 0 and 1")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_service = {}
    for e in _ordered(batch, {"request_outcome_observed"}):
        by_service.setdefault(e["service_ref"], []).append(e)
    alerts = []
    for service_ref, rows in sorted(by_service.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= time_window_seconds]
            total = sum(e["total_requests"] for e in members)
            failed = sum(e["failed_requests"] for e in members)
            if total >= minimum_requests and failed / total >= minimum_error_ratio:
                alerts.append({
                    "rule_id": "AVAIL-002", "service_ref": service_ref,
                    "total_requests": total, "failed_requests": failed,
                    "error_ratio": failed / total, "minimum_error_ratio": float(minimum_error_ratio),
                    "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "high",
                    "message": "The synthetic service request failure ratio exceeded the configured threshold.",
                })
                break
    return alerts


def detect_queue_backlog_growth(events: Any, threshold_depth: int = 1000,
                                minimum_duration_seconds: int = 300):
    """AVAIL-003: queue depth remains above a configured bound over time."""
    _positive_int(threshold_depth, "threshold_depth", 10_000_000)
    _positive_int(minimum_duration_seconds, "minimum_duration_seconds")
    batch = normalize_v4_events(events)
    by_queue = {}
    for e in _ordered(batch, {"queue_depth_observed"}):
        if e["queue_depth"] > threshold_depth:
            by_queue.setdefault((e["service_ref"], e["queue_ref"]), []).append(e)
    alerts = []
    for (service_ref, queue_ref), rows in sorted(by_queue.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= minimum_duration_seconds]
            if len(members) >= 2 and (end_time - _time(members[0]["timestamp"])).total_seconds() >= minimum_duration_seconds:
                alerts.append({
                    "rule_id": "AVAIL-003", "service_ref": service_ref, "queue_ref": queue_ref,
                    "count": len(members), "threshold_depth": threshold_depth,
                    "minimum_duration_seconds": minimum_duration_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "high",
                    "message": "Synthetic queue depth remained above the configured threshold for the required duration.",
                })
                break
    return alerts


def detect_capacity_saturation(events: Any, threshold_percent: float = 90.0,
                               minimum_duration_seconds: int = 180):
    """AVAIL-004: sustained service capacity utilization at or above threshold."""
    if type(threshold_percent) not in (int, float) or not 1 <= threshold_percent <= 100:
        raise ValueError("threshold_percent must be between 1 and 100")
    _positive_int(minimum_duration_seconds, "minimum_duration_seconds")
    batch = normalize_v4_events(events)
    by_service = {}
    for e in _ordered(batch, {"capacity_observed"}):
        if e["utilization_percent"] >= threshold_percent:
            by_service.setdefault(e["service_ref"], []).append(e)
    alerts = []
    for service_ref, rows in sorted(by_service.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= minimum_duration_seconds]
            if len(members) >= 2 and (end_time - _time(members[0]["timestamp"])).total_seconds() >= minimum_duration_seconds:
                alerts.append({
                    "rule_id": "AVAIL-004", "service_ref": service_ref, "count": len(members),
                    "threshold_percent": float(threshold_percent),
                    "minimum_duration_seconds": minimum_duration_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "high",
                    "message": "Synthetic service capacity remained at or above the configured saturation threshold.",
                })
                break
    return alerts


def detect_dependency_availability_cascade(events: Any, minimum_services: int = 3,
                                           time_window_seconds: int = 300):
    """AVAIL-005: multiple services unavailable with a shared dependency reference."""
    _positive_int(minimum_services, "minimum_services", 100)
    if minimum_services < 2:
        raise ValueError("minimum_services must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_dependency = {}
    for e in _ordered(batch, {"service_availability_observed"}):
        if e["availability_state"] == "unavailable":
            by_dependency.setdefault(e["dependency_ref"], []).append(e)
    alerts = []
    for dependency_ref, rows in sorted(by_dependency.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= time_window_seconds]
            services = sorted({e["service_ref"] for e in members})
            if len(services) >= minimum_services:
                contributors = [e for e in members if e["service_ref"] in services]
                alerts.append({
                    "rule_id": "AVAIL-005", "dependency_ref": dependency_ref,
                    "distinct_service_count": len(services), "count": len(contributors),
                    "minimum_services": minimum_services, "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in contributors],
                    "detection_timestamp": end["timestamp"], "severity": "high",
                    "message": "Multiple fictional services became unavailable while sharing the same declared dependency reference.",
                })
                break
    return alerts


def detect_priority3_availability_rules(events: Any):
    """Run AVAIL-001..005 in stable deterministic order."""
    batch = normalize_v4_events(events)
    alerts = (
        detect_elevated_service_latency(batch) + detect_error_rate_spike(batch)
        + detect_queue_backlog_growth(batch) + detect_capacity_saturation(batch)
        + detect_dependency_availability_cascade(batch)
    )
    return sorted(alerts, key=lambda a: (a["rule_id"], a["detection_timestamp"],
                                         a.get("service_ref", a.get("dependency_ref", "")),
                                         tuple(a["related_event_ids"])))
