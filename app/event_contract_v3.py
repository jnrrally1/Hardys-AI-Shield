"""Strict additive parser for fictional Priority 2 event-contract v3."""

import re
from datetime import datetime
from typing import Any

from app.log_parser import VALID_USERNAMES, VALID_SIMULATED_SOURCE_IDS

COMMON_FIELDS = frozenset({
    "event_id", "event_version", "event_type", "username",
    "simulated_source_id", "timestamp", "simulated",
})
EVENT_FIELDS = {
    "web_request_observed": frozenset({
        "request_ref", "endpoint_class", "http_method", "path_class",
        "pattern_codes", "origin_class", "csrf_decision",
        "request_shape", "response_class",
    }),
    "api_request_observed": frozenset({
        "request_ref", "endpoint_class", "token_ref", "target_username",
        "actor_role", "authentication_decision", "authorization_decision",
        "rate_limit_decision", "parameter_profile", "response_class",
    }),
    "data_access_observed": frozenset({
        "operation_ref", "data_flow_ref", "operation_type", "record_category",
        "record_count", "owner_username", "authorization_decision", "sensitivity",
    }),
    "data_export_observed": frozenset({
        "operation_ref", "data_flow_ref", "export_ref", "record_category",
        "record_count", "owner_username", "authorization_decision", "export_format",
    }),
    "data_access_timing_observed": frozenset({
        "operation_ref", "data_flow_ref", "operation_type", "record_category",
        "record_count", "owner_username", "authorization_decision", "sensitivity",
        "access_time_profile", "time_baseline_ref",
    }),
}
WEB_ENDPOINTS = frozenset({
    "home", "login", "account", "enrolment", "results", "finance",
    "admin_console", "upload", "download", "unknown",
})
API_ENDPOINTS = frozenset({
    "profile_read", "enrolment_read", "results_read", "finance_read",
    "account_update", "admin_role", "data_export", "unknown",
})
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE", "CONNECT"})
PATTERN_CODES = frozenset({
    "sqli", "xss", "csrf", "path_traversal", "file_inclusion",
    "command_injection", "malformed",
})
ROLES = frozenset({"student", "staff", "support", "administrator"})
RESPONSE_CLASSES = frozenset({
    "success", "denied", "not_found", "client_error", "server_error",
    "unexpected", "empty", "unexpected_shape",
})
RECORD_CATEGORIES = frozenset({"profile", "enrolment", "results", "finance", "identity"})
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_REFERENCE = re.compile(r"SIMREF-[a-z0-9]{8,32}\Z")
_TOKEN_REFERENCE = re.compile(r"SIMTOKEN-[a-z0-9]{8,32}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ValueError("Event timestamp must use canonical UTC format")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("Event timestamp is invalid") from None


def _reference(value: Any, pattern: re.Pattern[str], message: str) -> None:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(message)


def _choice(event: dict[str, Any], field: str, choices: frozenset[str]) -> None:
    value = event[field]
    if not isinstance(value, str) or value not in choices:
        raise ValueError("Event contains an unsupported categorical value")


def normalize_v3_event(event: Any) -> dict[str, Any]:
    """Validate one exact v3 event shape; raw request/data content is never accepted."""
    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")
    kind = event.get("event_type")
    if not isinstance(kind, str) or kind not in EVENT_FIELDS:
        raise ValueError("Event type is not supported by contract v3")
    if set(event) != COMMON_FIELDS | EVENT_FIELDS[kind]:
        raise ValueError("Event fields do not match the contract v3 schema")
    if type(event["event_version"]) is not int or event["event_version"] != 3:
        raise ValueError("Event version must be integer 3")
    if event["simulated"] is not True:
        raise ValueError("Only explicitly simulated events are accepted")
    _reference(event["event_id"], _EVENT_ID, "Event ID is invalid")
    if not isinstance(event["username"], str) or event["username"] not in VALID_USERNAMES:
        raise ValueError("Username must be a documented fictional test account")
    if not isinstance(event["simulated_source_id"], str) or event["simulated_source_id"] not in VALID_SIMULATED_SOURCE_IDS:
        raise ValueError("Simulated source ID is invalid")
    _timestamp(event["timestamp"])

    if kind == "web_request_observed":
        _reference(event["request_ref"], _REFERENCE, "Request reference is invalid")
        _choice(event, "endpoint_class", WEB_ENDPOINTS)
        _choice(event, "http_method", HTTP_METHODS)
        _choice(event, "path_class", frozenset({"known", "unusual", "restricted", "nonexistent"}))
        patterns = event["pattern_codes"]
        if (not isinstance(patterns, list)
                or any(not isinstance(code, str) or code not in PATTERN_CODES for code in patterns)
                or len(patterns) != len(set(patterns))):
            raise ValueError("Request pattern codes are invalid")
        _choice(event, "origin_class", frozenset({"same_site", "cross_site", "missing", "unknown"}))
        _choice(event, "csrf_decision", frozenset({"passed", "failed", "missing", "not_applicable"}))
        _choice(event, "request_shape", frozenset({"well_formed", "malformed"}))
        _choice(event, "response_class", RESPONSE_CLASSES)

    elif kind == "api_request_observed":
        _reference(event["request_ref"], _REFERENCE, "Request reference is invalid")
        _choice(event, "endpoint_class", API_ENDPOINTS)
        _reference(event["token_ref"], _TOKEN_REFERENCE, "Synthetic token reference is invalid")
        if not isinstance(event["target_username"], str) or event["target_username"] not in VALID_USERNAMES:
            raise ValueError("Target must be a documented fictional account")
        _choice(event, "actor_role", ROLES)
        _choice(event, "authentication_decision", frozenset({"valid", "missing", "invalid", "not_required"}))
        _choice(event, "authorization_decision", frozenset({"allowed", "denied"}))
        _choice(event, "rate_limit_decision", frozenset({"within_limit", "limited"}))
        _choice(event, "parameter_profile", frozenset({"expected", "modified", "unexpected", "malformed"}))
        _choice(event, "response_class", RESPONSE_CLASSES)

    elif kind == "data_access_observed":
        _reference(event["operation_ref"], _REFERENCE, "Operation reference is invalid")
        _reference(event["data_flow_ref"], _REFERENCE, "Data-flow reference is invalid")
        _choice(event, "operation_type", frozenset({"read", "update", "delete", "download"}))
        _choice(event, "record_category", RECORD_CATEGORIES)
        if type(event["record_count"]) is not int or not 0 <= event["record_count"] <= 10_000:
            raise ValueError("Synthetic record count is invalid")
        if not isinstance(event["owner_username"], str) or event["owner_username"] not in VALID_USERNAMES:
            raise ValueError("Record owner must be a documented fictional account")
        _choice(event, "authorization_decision", frozenset({"allowed", "denied"}))
        _choice(event, "sensitivity", frozenset({"normal", "sensitive", "restricted"}))

    elif kind == "data_access_timing_observed":
        _reference(event["operation_ref"], _REFERENCE, "Operation reference is invalid")
        _reference(event["data_flow_ref"], _REFERENCE, "Data-flow reference is invalid")
        _choice(event, "operation_type", frozenset({"read", "download"}))
        _choice(event, "record_category", RECORD_CATEGORIES)
        if type(event["record_count"]) is not int or not 0 <= event["record_count"] <= 10_000:
            raise ValueError("Synthetic record count is invalid")
        if not isinstance(event["owner_username"], str) or event["owner_username"] not in VALID_USERNAMES:
            raise ValueError("Record owner must be a documented fictional account")
        _choice(event, "authorization_decision", frozenset({"allowed", "denied"}))
        _choice(event, "sensitivity", frozenset({"normal", "sensitive", "restricted"}))
        _choice(event, "access_time_profile", frozenset({"within_baseline", "outside_baseline"}))
        _reference(event["time_baseline_ref"], _REFERENCE, "Time-baseline reference is invalid")

    else:
        _reference(event["operation_ref"], _REFERENCE, "Operation reference is invalid")
        _reference(event["data_flow_ref"], _REFERENCE, "Data-flow reference is invalid")
        _reference(event["export_ref"], _REFERENCE, "Export reference is invalid")
        _choice(event, "record_category", RECORD_CATEGORIES)
        if type(event["record_count"]) is not int or not 0 <= event["record_count"] <= 10_000:
            raise ValueError("Synthetic record count is invalid")
        if not isinstance(event["owner_username"], str) or event["owner_username"] not in VALID_USERNAMES:
            raise ValueError("Record owner must be a documented fictional account")
        _choice(event, "authorization_decision", frozenset({"allowed", "denied"}))
        _choice(event, "export_format", frozenset({"csv", "pdf", "archive", "other"}))
    return dict(event)


def normalize_v3_events(events: Any) -> list[dict[str, Any]]:
    """Validate a v3-only batch and enforce unique event/request/operation/export IDs."""
    if not isinstance(events, (list, tuple)) or not events:
        raise ValueError("A non-empty v3 event batch is required")
    normalized = [normalize_v3_event(event) for event in events]
    event_ids = [event["event_id"] for event in normalized]
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("Duplicate event IDs are not accepted")

    unique_refs: set[tuple[str, str]] = set()
    for event in normalized:
        fields = []
        if event["event_type"] in {"web_request_observed", "api_request_observed"}:
            fields.append(("request_ref", event["request_ref"]))
        else:
            fields.append(("operation_ref", event["operation_ref"]))
            if event["event_type"] == "data_export_observed":
                fields.append(("export_ref", event["export_ref"]))
        for field, value in fields:
            key = (field, value)
            if key in unique_refs:
                raise ValueError("Duplicate unique event reference")
            unique_refs.add(key)
    return normalized
