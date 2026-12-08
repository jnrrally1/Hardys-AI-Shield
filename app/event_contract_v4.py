"""Strict synthetic-only event contract v4 for Priority 3 rule families."""
import re
from datetime import datetime
from typing import Any

from app.log_parser import VALID_SIMULATED_SOURCE_IDS

COMMON_FIELDS = frozenset({
    "event_id", "event_version", "event_type", "simulated_source_id", "timestamp", "simulated",
})
EVENT_FIELDS = {
    "service_heartbeat_expected": frozenset({"service_ref", "expected_at", "grace_seconds"}),
    "service_heartbeat_observed": frozenset({"service_ref", "health_state"}),
    "service_health_observed": frozenset({"service_ref", "health_state", "failure_code"}),
    "resource_pressure_observed": frozenset({"service_ref", "resource_kind", "utilization_percent"}),
    "service_restart_observed": frozenset({"service_ref", "restart_reason"}),
    "dependency_health_observed": frozenset({"service_ref", "dependency_ref", "service_state", "dependency_state"}),
    "service_latency_observed": frozenset({"service_ref", "latency_ms"}),
    "request_outcome_observed": frozenset({"service_ref", "total_requests", "failed_requests"}),
    "queue_depth_observed": frozenset({"service_ref", "queue_ref", "queue_depth"}),
    "capacity_observed": frozenset({"service_ref", "utilization_percent"}),
    "service_availability_observed": frozenset({"service_ref", "dependency_ref", "availability_state"}),
    "artifact_digest_observed": frozenset({"artifact_ref", "observed_sha256", "expected_sha256"}),
    "configuration_profile_observed": frozenset({"artifact_ref", "baseline_ref", "observed_profile", "expected_profile"}),
    "audit_sequence_observed": frozenset({"stream_ref", "sequence_number"}),
    "evidence_digest_link_observed": frozenset({"evidence_ref", "observed_previous_digest", "expected_previous_digest"}),
    "policy_revision_observed": frozenset({"policy_ref", "observed_revision", "permitted_revisions"}),
    "telemetry_observation_expected": frozenset({"telemetry_source_ref", "expected_at", "grace_seconds"}),
    "telemetry_clock_observed": frozenset({"telemetry_source_ref", "source_timestamp", "reference_timestamp"}),
    "telemetry_ingestion_observed": frozenset({"telemetry_source_ref", "observed_at", "ingested_at"}),
    "telemetry_source_state_observed": frozenset({"telemetry_source_ref", "source_state"}),
    "monitoring_alert_observed": frozenset({"alert_fingerprint"}),
}
_REF_PATTERNS = {
    "service_ref": re.compile(r"SIMSERVICE-[a-z0-9]{8,24}\Z"),
    "dependency_ref": re.compile(r"SIMDEP-[a-z0-9]{8,24}\Z"),
    "queue_ref": re.compile(r"SIMQUEUE-[a-z0-9]{8,24}\Z"),
    "artifact_ref": re.compile(r"SIMART-[a-z0-9]{8,24}\Z"),
    "baseline_ref": re.compile(r"SIMBASE-[a-z0-9]{8,24}\Z"),
    "stream_ref": re.compile(r"SIMSTREAM-[a-z0-9]{8,24}\Z"),
    "evidence_ref": re.compile(r"SIMEVID-[a-z0-9]{8,24}\Z"),
    "policy_ref": re.compile(r"SIMPOL-[a-z0-9]{8,24}\Z"),
    "telemetry_source_ref": re.compile(r"SIMTEL-[a-z0-9]{8,24}\Z"),
    "alert_fingerprint": re.compile(r"SIMALERT-[a-z0-9]{8,24}\Z"),
}
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
HEALTH_STATES = frozenset({"healthy", "degraded", "unhealthy", "unavailable"})
RESOURCE_KINDS = frozenset({"cpu", "memory", "storage"})
FAILURE_CODES = frozenset({"probe_failed", "timeout", "dependency_unavailable", "unexpected_state"})
RESTART_REASONS = frozenset({"scheduled", "health_recovery", "unexpected", "unknown"})
SERVICE_STATES = frozenset({"healthy", "degraded", "unhealthy", "unavailable"})
PROFILE_CODES = frozenset({"baseline_a", "baseline_b", "profile_a", "profile_b", "unknown"})
REVISION_CODES = frozenset({"revision_1", "revision_2", "revision_3", "unknown"})


def _timestamp(value: Any, field: str) -> None:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ValueError(f"{field} must use canonical UTC format")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError(f"{field} is invalid") from None


def _choice(event: dict[str, Any], field: str, choices: frozenset[str]) -> None:
    value = event[field]
    if not isinstance(value, str) or value not in choices:
        raise ValueError("Event contains an unsupported categorical value")


def normalize_v4_event(event: Any) -> dict[str, Any]:
    """Validate one exact v4 event; raw infrastructure data is not accepted."""
    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")
    kind = event.get("event_type")
    if not isinstance(kind, str) or kind not in EVENT_FIELDS:
        raise ValueError("Event type is not supported by contract v4")
    if set(event) != COMMON_FIELDS | EVENT_FIELDS[kind]:
        raise ValueError("Event fields do not match the contract v4 schema")
    if type(event["event_version"]) is not int or event["event_version"] != 4:
        raise ValueError("Event version must be integer 4")
    if event["simulated"] is not True:
        raise ValueError("Only explicitly simulated events are accepted")
    if not isinstance(event["event_id"], str) or not _EVENT_ID.fullmatch(event["event_id"]):
        raise ValueError("Event ID is invalid")
    if not isinstance(event["simulated_source_id"], str) or event["simulated_source_id"] not in VALID_SIMULATED_SOURCE_IDS:
        raise ValueError("Simulated source ID is invalid")
    _timestamp(event["timestamp"], "timestamp")

    for field, pattern in _REF_PATTERNS.items():
        if field in event and (not isinstance(event[field], str) or not pattern.fullmatch(event[field])):
            raise ValueError("Synthetic reference is invalid")
    for field in ("expected_at", "source_timestamp", "reference_timestamp", "observed_at", "ingested_at"):
        if field in event:
            _timestamp(event[field], field)

    if kind in {"service_heartbeat_observed"}:
        _choice(event, "health_state", HEALTH_STATES)
            raise ValueError("Health state is unsupported")
    elif kind == "service_health_observed":
        _choice(event, "health_state", HEALTH_STATES)
        _choice(event, "failure_code", FAILURE_CODES)
            raise ValueError("Service health classification is unsupported")
    elif kind == "resource_pressure_observed":
        _choice(event, "resource_kind", RESOURCE_KINDS)
            raise ValueError("Resource kind is unsupported")
        if type(event["utilization_percent"]) not in (int, float) or not 0 <= event["utilization_percent"] <= 100:
            raise ValueError("Utilization percentage is invalid")
    elif kind == "service_restart_observed":
        _choice(event, "restart_reason", RESTART_REASONS)
            raise ValueError("Restart reason is unsupported")
    elif kind == "dependency_health_observed":
        _choice(event, "service_state", SERVICE_STATES)
        _choice(event, "dependency_state", SERVICE_STATES)
            raise ValueError("Dependency health state is unsupported")
    elif kind == "service_latency_observed":
        if type(event["latency_ms"]) is not int or not 0 <= event["latency_ms"] <= 600_000:
            raise ValueError("Latency measurement is invalid")
    elif kind == "request_outcome_observed":
        if (type(event["total_requests"]) is not int or not 1 <= event["total_requests"] <= 1_000_000
                or type(event["failed_requests"]) is not int
                or not 0 <= event["failed_requests"] <= event["total_requests"]):
            raise ValueError("Request outcome counts are invalid")
    elif kind == "queue_depth_observed":
        if type(event["queue_depth"]) is not int or not 0 <= event["queue_depth"] <= 10_000_000:
            raise ValueError("Queue depth is invalid")
    elif kind == "capacity_observed":
        if type(event["utilization_percent"]) not in (int, float) or not 0 <= event["utilization_percent"] <= 100:
            raise ValueError("Capacity utilization is invalid")
    elif kind == "service_availability_observed":
        _choice(event, "availability_state", frozenset({"available", "unavailable", "degraded"}))
            raise ValueError("Availability state is unsupported")
    elif kind == "artifact_digest_observed":
        if not all(isinstance(event[k], str) and _SHA256.fullmatch(event[k])
                   for k in ("observed_sha256", "expected_sha256")):
            raise ValueError("SHA-256 digest format is invalid")
    elif kind == "configuration_profile_observed":
        _choice(event, "observed_profile", PROFILE_CODES)
        _choice(event, "expected_profile", PROFILE_CODES)
            raise ValueError("Configuration profile is unsupported")
    elif kind == "audit_sequence_observed":
        if type(event["sequence_number"]) is not int or not 1 <= event["sequence_number"] <= 1_000_000_000:
            raise ValueError("Audit sequence number is invalid")
    elif kind == "evidence_digest_link_observed":
        if not all(isinstance(event[k], str) and _SHA256.fullmatch(event[k])
                   for k in ("observed_previous_digest", "expected_previous_digest")):
            raise ValueError("Evidence digest format is invalid")
    elif kind == "policy_revision_observed":
        _choice(event, "observed_revision", REVISION_CODES)
            raise ValueError("Policy revision is unsupported")
        values = event["permitted_revisions"]
        if (not isinstance(values, list) or not values
                or any(not isinstance(v, str) or v not in REVISION_CODES for v in values)
                or len(values) != len(set(values))):
            raise ValueError("Permitted policy revisions are invalid")
    elif kind in {"service_heartbeat_expected", "telemetry_observation_expected"}:
        if type(event["grace_seconds"]) is not int or not 1 <= event["grace_seconds"] <= 86_400:
            raise ValueError("Observation grace period is invalid")
    elif kind == "telemetry_source_state_observed":
        _choice(event, "source_state", frozenset({"healthy", "degraded", "reset", "disconnected"}))
            raise ValueError("Telemetry source state is unsupported")
    elif kind == "monitoring_alert_observed":
        pass
    return dict(event)


def normalize_v4_events(events: Any) -> list[dict[str, Any]]:
    """Validate a non-empty v4 batch and reject duplicate event IDs."""
    if not isinstance(events, (list, tuple)) or not events:
        raise ValueError("A non-empty v4 event batch is required")
    normalized = [normalize_v4_event(event) for event in events]
    ids = [e["event_id"] for e in normalized]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate event IDs are not accepted")
    return normalized
