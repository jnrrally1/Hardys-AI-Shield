"""Strict metadata contract for all 20 Priority 3 alerts."""
import re
from datetime import datetime

from app.event_contract_v4 import (
    RESOURCE_KINDS, PROFILE_CODES, REVISION_CODES,
)

_FIELDS = {
    "INFRA-001": {"rule_id", "service_ref", "count", "grace_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INFRA-002": {"rule_id", "service_ref", "count", "minimum_failures", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INFRA-003": {"rule_id", "service_ref", "resource_kind", "count", "threshold_percent", "minimum_duration_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INFRA-004": {"rule_id", "service_ref", "count", "minimum_restarts", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INFRA-005": {"rule_id", "service_ref", "dependency_ref", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "AVAIL-001": {"rule_id", "service_ref", "count", "threshold_ms", "minimum_observations", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "AVAIL-002": {"rule_id", "service_ref", "total_requests", "failed_requests", "error_ratio", "minimum_error_ratio", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "AVAIL-003": {"rule_id", "service_ref", "queue_ref", "count", "threshold_depth", "minimum_duration_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "AVAIL-004": {"rule_id", "service_ref", "count", "threshold_percent", "minimum_duration_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "AVAIL-005": {"rule_id", "dependency_ref", "distinct_service_count", "count", "minimum_services", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INTEGRITY-001": {"rule_id", "artifact_ref", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INTEGRITY-002": {"rule_id", "artifact_ref", "baseline_ref", "observed_profile", "expected_profile", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INTEGRITY-003": {"rule_id", "stream_ref", "missing_sequence_count", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INTEGRITY-004": {"rule_id", "evidence_ref", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "INTEGRITY-005": {"rule_id", "policy_ref", "observed_revision", "permitted_revisions", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "MON-001": {"rule_id", "telemetry_source_ref", "count", "grace_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "MON-002": {"rule_id", "telemetry_source_ref", "skew_seconds", "tolerance_seconds", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "MON-003": {"rule_id", "telemetry_source_ref", "lag_seconds", "maximum_lag_seconds", "count", "related_event_ids", "detection_timestamp", "severity", "message"},
    "MON-004": {"rule_id", "telemetry_source_ref", "count", "minimum_resets", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "MON-005": {"rule_id", "alert_fingerprint", "count", "minimum_repeats", "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
}
_SEVERITY = {
    "INFRA-001": "medium", "INFRA-002": "high", "INFRA-003": "high", "INFRA-004": "medium", "INFRA-005": "medium",
    "AVAIL-001": "medium", "AVAIL-002": "high", "AVAIL-003": "high", "AVAIL-004": "high", "AVAIL-005": "high",
    "INTEGRITY-001": "high", "INTEGRITY-002": "medium", "INTEGRITY-003": "medium", "INTEGRITY-004": "high", "INTEGRITY-005": "medium",
    "MON-001": "medium", "MON-002": "medium", "MON-003": "medium", "MON-004": "medium", "MON-005": "low",
}
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_REF = re.compile(r"SIM(?:SERVICE|DEP|QUEUE|ART|BASE|STREAM|EVID|POL|TEL|ALERT)-[a-z0-9]{8,24}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _int(value, minimum=1, maximum=1_000_000_000):
    return type(value) is int and minimum <= value <= maximum


def validate_priority3_alert(alert):
    """Validate exact alert shape and bounded metadata; not event provenance."""
    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary")
    rule_id = alert.get("rule_id")
    if rule_id not in _FIELDS or set(alert) != _FIELDS[rule_id]:
        raise ValueError("Alert fields do not match a Priority 3 rule")
    if alert["severity"] != _SEVERITY[rule_id]:
        raise ValueError("Alert severity does not match its rule")
    if not isinstance(alert["message"], str) or not alert["message"].strip():
        raise ValueError("Alert message is required")
    if not isinstance(alert["detection_timestamp"], str) or not _TIMESTAMP.fullmatch(alert["detection_timestamp"]):
        raise ValueError("Alert timestamp must use canonical UTC format")
    try:
        datetime.strptime(alert["detection_timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("Alert timestamp is invalid") from None
    refs = alert["related_event_ids"]
    if (not isinstance(refs, list) or not refs
            or any(not isinstance(x, str) or not _EVENT_ID.fullmatch(x) for x in refs)
            or len(refs) != len(set(refs))):
        raise ValueError("Alert event references are invalid")
    if "count" in alert and (not _int(alert["count"]) or alert["count"] != len(refs)):
        raise ValueError("Alert count does not match its event references")

    for field in ("service_ref", "dependency_ref", "queue_ref", "artifact_ref",
                  "baseline_ref", "stream_ref", "evidence_ref", "policy_ref",
                  "telemetry_source_ref", "alert_fingerprint"):
        if field in alert and (not isinstance(alert[field], str) or not _REF.fullmatch(alert[field])):
            raise ValueError("Alert synthetic reference is invalid")

    for field in ("grace_seconds", "time_window_seconds", "minimum_duration_seconds",
                  "minimum_failures", "minimum_restarts", "minimum_observations",
                  "threshold_ms", "threshold_depth", "minimum_services", "tolerance_seconds",
                  "maximum_lag_seconds", "minimum_resets", "minimum_repeats",
                  "skew_seconds", "lag_seconds", "missing_sequence_count",
                  "total_requests", "failed_requests", "distinct_service_count"):
        if field in alert and not _int(alert[field], 0 if field in {"failed_requests", "skew_seconds", "lag_seconds"} else 1):
            raise ValueError("Alert numeric metadata is invalid")
    for field in ("threshold_percent", "error_ratio", "minimum_error_ratio"):
        if field in alert and (type(alert[field]) not in (int, float) or not 0 <= alert[field] <= 100):
            raise ValueError("Alert ratio/percentage metadata is invalid")
    if "resource_kind" in alert and alert["resource_kind"] not in RESOURCE_KINDS:
        raise ValueError("Resource kind is invalid")
    if "observed_profile" in alert and alert["observed_profile"] not in PROFILE_CODES:
        raise ValueError("Observed profile is invalid")
    if "expected_profile" in alert and alert["expected_profile"] not in PROFILE_CODES:
        raise ValueError("Expected profile is invalid")
    if "observed_revision" in alert and alert["observed_revision"] not in REVISION_CODES:
        raise ValueError("Observed revision is invalid")
    if "permitted_revisions" in alert:
        values = alert["permitted_revisions"]
        if (not isinstance(values, list) or not values
                or any(not isinstance(x, str) or x not in REVISION_CODES for x in values)
                or len(values) != len(set(values))):
            raise ValueError("Permitted revisions are invalid")
    if rule_id == "AVAIL-002":
        if (alert["failed_requests"] > alert["total_requests"]
                or alert["error_ratio"] != alert["failed_requests"] / alert["total_requests"]
                or alert["error_ratio"] < alert["minimum_error_ratio"]):
            raise ValueError("AVAIL-002 ratio metadata is inconsistent")
    if rule_id == "AVAIL-005" and alert["distinct_service_count"] < alert["minimum_services"]:
        raise ValueError("AVAIL-005 service threshold is invalid")
    return dict(alert)
