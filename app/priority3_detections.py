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


def detect_artifact_digest_mismatch(events: Any):
    """INTEGRITY-001: compare supplied observed and expected SHA-256 digests."""
    batch = normalize_v4_events(events)
    return [{
        "rule_id": "INTEGRITY-001", "artifact_ref": e["artifact_ref"], "count": 1,
        "related_event_ids": [e["event_id"]], "detection_timestamp": e["timestamp"],
        "severity": "high",
        "message": "The observed synthetic artifact digest differed from the separately supplied expected digest; authenticity is not established.",
    } for e in _ordered(batch, {"artifact_digest_observed"})
      if e["observed_sha256"] != e["expected_sha256"]]


def detect_configuration_baseline_drift(events: Any):
    """INTEGRITY-002: identify differing synthetic configuration profile codes."""
    batch = normalize_v4_events(events)
    return [{
        "rule_id": "INTEGRITY-002", "artifact_ref": e["artifact_ref"],
        "baseline_ref": e["baseline_ref"], "observed_profile": e["observed_profile"],
        "expected_profile": e["expected_profile"], "count": 1,
        "related_event_ids": [e["event_id"]], "detection_timestamp": e["timestamp"],
        "severity": "medium",
        "message": "The observed synthetic configuration profile differed from the explicitly supplied baseline profile.",
    } for e in _ordered(batch, {"configuration_profile_observed"})
      if e["observed_profile"] != e["expected_profile"]]


def detect_audit_sequence_gaps(events: Any):
    """INTEGRITY-003: detect missing sequence values between observed records in a stream."""
    batch = normalize_v4_events(events)
    by_stream = {}
    for e in _ordered(batch, {"audit_sequence_observed"}):
        by_stream.setdefault(e["stream_ref"], []).append(e)
    alerts = []
    for stream_ref, rows in sorted(by_stream.items()):
        rows = sorted(rows, key=lambda e: (e["sequence_number"], e["timestamp"], e["event_id"]))
        for previous, current in zip(rows, rows[1:]):
            gap = current["sequence_number"] - previous["sequence_number"] - 1
            if gap > 0:
                alerts.append({
                    "rule_id": "INTEGRITY-003", "stream_ref": stream_ref,
                    "missing_sequence_count": gap, "count": 2,
                    "related_event_ids": [previous["event_id"], current["event_id"]],
                    "detection_timestamp": current["timestamp"], "severity": "medium",
                    "message": "A gap in the observed synthetic audit sequence was detected; missing record contents are not inferred.",
                })
    return alerts


def detect_evidence_digest_link_mismatch(events: Any):
    """INTEGRITY-004: compare supplied adjacent synthetic evidence digest links."""
    batch = normalize_v4_events(events)
    return [{
        "rule_id": "INTEGRITY-004", "evidence_ref": e["evidence_ref"], "count": 1,
        "related_event_ids": [e["event_id"]], "detection_timestamp": e["timestamp"],
        "severity": "high",
        "message": "The supplied synthetic evidence-chain digest link did not match its expected previous digest; authenticity is not established.",
    } for e in _ordered(batch, {"evidence_digest_link_observed"})
      if e["observed_previous_digest"] != e["expected_previous_digest"]]


def detect_unexpected_policy_revision(events: Any):
    """INTEGRITY-005: compare a synthetic policy revision with its event-supplied allowlist."""
    batch = normalize_v4_events(events)
    return [{
        "rule_id": "INTEGRITY-005", "policy_ref": e["policy_ref"],
        "observed_revision": e["observed_revision"],
        "permitted_revisions": list(e["permitted_revisions"]), "count": 1,
        "related_event_ids": [e["event_id"]], "detection_timestamp": e["timestamp"],
        "severity": "medium",
        "message": "The observed synthetic policy revision was absent from the explicitly supplied permitted revision set.",
    } for e in _ordered(batch, {"policy_revision_observed"})
      if e["observed_revision"] not in e["permitted_revisions"]]


def detect_priority3_integrity_rules(events: Any):
    """Run INTEGRITY-001..005 in stable deterministic order."""
    batch = normalize_v4_events(events)
    alerts = (
        detect_artifact_digest_mismatch(batch) + detect_configuration_baseline_drift(batch)
        + detect_audit_sequence_gaps(batch) + detect_evidence_digest_link_mismatch(batch)
        + detect_unexpected_policy_revision(batch)
    )
    return sorted(alerts, key=lambda a: (a["rule_id"], a["detection_timestamp"],
                                         a.get("artifact_ref", a.get("stream_ref", a.get("evidence_ref", a.get("policy_ref", "")))),
                                         tuple(a["related_event_ids"])))


def detect_telemetry_source_gap(events: Any):
    """MON-001: expected telemetry observation missing within an inclusive grace window."""
    batch = normalize_v4_events(events)
    expected = _ordered(batch, {"telemetry_observation_expected"})
    observed = _ordered(batch, {"telemetry_clock_observed", "telemetry_ingestion_observed",
                                "telemetry_source_state_observed"})
    alerts = []
    for item in expected:
        start = _time(item["expected_at"])
        end = start + timedelta(seconds=item["grace_seconds"])
        received = any(
            e["telemetry_source_ref"] == item["telemetry_source_ref"]
            and start <= _time(e["timestamp"]) <= end for e in observed
        )
        if not received:
            alerts.append({
                "rule_id": "MON-001", "telemetry_source_ref": item["telemetry_source_ref"],
                "count": 1, "grace_seconds": item["grace_seconds"],
                "related_event_ids": [item["event_id"]], "detection_timestamp": _stamp(end),
                "severity": "medium",
                "message": "An expected fictional telemetry observation was not received within its configured grace period.",
            })
    return alerts


def detect_telemetry_clock_skew(events: Any, tolerance_seconds: int = 120):
    """MON-002: compare source and reference timestamps using a supplied tolerance."""
    _positive_int(tolerance_seconds, "tolerance_seconds", 86400)
    batch = normalize_v4_events(events)
    alerts = []
    for e in _ordered(batch, {"telemetry_clock_observed"}):
        skew = abs((_time(e["source_timestamp"]) - _time(e["reference_timestamp"])).total_seconds())
        if skew > tolerance_seconds:
            alerts.append({
                "rule_id": "MON-002", "telemetry_source_ref": e["telemetry_source_ref"],
                "skew_seconds": int(skew), "tolerance_seconds": tolerance_seconds,
                "count": 1, "related_event_ids": [e["event_id"]],
                "detection_timestamp": e["timestamp"], "severity": "medium",
                "message": "A fictional telemetry source timestamp differed from its supplied reference clock beyond the configured tolerance.",
            })
    return alerts


def detect_telemetry_ingestion_lag(events: Any, maximum_lag_seconds: int = 300):
    """MON-003: flag observation-to-ingestion delays above the configured maximum."""
    _positive_int(maximum_lag_seconds, "maximum_lag_seconds", 86400)
    batch = normalize_v4_events(events)
    alerts = []
    for e in _ordered(batch, {"telemetry_ingestion_observed"}):
        lag = (_time(e["ingested_at"]) - _time(e["observed_at"])).total_seconds()
        if lag > maximum_lag_seconds:
            alerts.append({
                "rule_id": "MON-003", "telemetry_source_ref": e["telemetry_source_ref"],
                "lag_seconds": int(lag), "maximum_lag_seconds": maximum_lag_seconds,
                "count": 1, "related_event_ids": [e["event_id"]],
                "detection_timestamp": e["timestamp"], "severity": "medium",
                "message": "Synthetic telemetry ingestion lag exceeded the configured maximum delay.",
            })
    return alerts


def detect_telemetry_reset_churn(events: Any, minimum_resets: int = 4,
                                 time_window_seconds: int = 600):
    """MON-004: repeated reset observations from one synthetic telemetry source."""
    _positive_int(minimum_resets, "minimum_resets", 100)
    if minimum_resets < 2:
        raise ValueError("minimum_resets must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_source = {}
    for e in _ordered(batch, {"telemetry_source_state_observed"}):
        if e["source_state"] == "reset":
            by_source.setdefault(e["telemetry_source_ref"], []).append(e)
    alerts = []
    for source_ref, rows in sorted(by_source.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= time_window_seconds]
            if len(members) >= minimum_resets:
                alerts.append({
                    "rule_id": "MON-004", "telemetry_source_ref": source_ref,
                    "count": len(members), "minimum_resets": minimum_resets,
                    "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "medium",
                    "message": "A fictional telemetry source reported repeated reset states within the configured window.",
                })
                break
    return alerts


def detect_monitoring_alert_storm(events: Any, minimum_repeats: int = 20,
                                  time_window_seconds: int = 300):
    """MON-005: repeated identical synthetic alert fingerprints in a bounded window."""
    _positive_int(minimum_repeats, "minimum_repeats", 10000)
    if minimum_repeats < 2:
        raise ValueError("minimum_repeats must be at least 2")
    _positive_int(time_window_seconds, "time_window_seconds")
    batch = normalize_v4_events(events)
    by_fingerprint = {}
    for e in _ordered(batch, {"monitoring_alert_observed"}):
        by_fingerprint.setdefault(e["alert_fingerprint"], []).append(e)
    alerts = []
    for fingerprint, rows in sorted(by_fingerprint.items()):
        for end in rows:
            end_time = _time(end["timestamp"])
            members = [e for e in rows if 0 <= (end_time - _time(e["timestamp"])).total_seconds() <= time_window_seconds]
            if len(members) >= minimum_repeats:
                alerts.append({
                    "rule_id": "MON-005", "alert_fingerprint": fingerprint,
                    "count": len(members), "minimum_repeats": minimum_repeats,
                    "time_window_seconds": time_window_seconds,
                    "related_event_ids": [e["event_id"] for e in members],
                    "detection_timestamp": end["timestamp"], "severity": "low",
                    "message": "A repeated synthetic monitoring alert fingerprint exceeded the configured volume threshold.",
                })
                break
    return alerts


def detect_priority3_monitoring_rules(events: Any):
    """Run MON-001..005 in stable deterministic order."""
    batch = normalize_v4_events(events)
    alerts = (
        detect_telemetry_source_gap(batch) + detect_telemetry_clock_skew(batch)
        + detect_telemetry_ingestion_lag(batch) + detect_telemetry_reset_churn(batch)
        + detect_monitoring_alert_storm(batch)
    )
    return sorted(alerts, key=lambda a: (a["rule_id"], a["detection_timestamp"],
                                         a.get("telemetry_source_ref", a.get("alert_fingerprint", "")),
                                         tuple(a["related_event_ids"])))
