"""Strict, standalone parser for the Priority 2 web/API/data event contract."""

import re
from datetime import datetime
from typing import Any

CONTRACT_ID = "web-api-data-event-v1"
EVENT_VERSION = 1

COMMON_FIELDS = frozenset({
    "event_id", "event_version", "event_type", "timestamp",
    "simulated", "simulated_source_id",
})
EVENT_FIELDS = {
    "web_request_observed": frozenset({
        "actor_ref", "route_template_id", "method", "status_code",
        "indicator_codes", "method_policy_result",
    }),
    "api_request_observed": frozenset({
        "client_ref", "route_template_id", "method", "status_code",
        "authn_result", "authz_result", "rate_limit_result",
    }),
    "data_access_observed": frozenset({
        "actor_ref", "actor_role", "resource_owner_ref", "data_class",
        "operation", "outcome", "record_count_bucket",
    }),
    "data_export_observed": frozenset({
        "actor_ref", "actor_role", "data_class", "export_ref",
        "outcome", "record_count_bucket",
    }),
}
EVENT_TYPES = frozenset(EVENT_FIELDS)
SOURCES = frozenset({"sim_src_01", "sim_src_02", "sim_src_03"})
USERS = frozenset(f"SIMUSER-{n:02d}" for n in range(1, 6))
CLIENTS = frozenset(f"SIMCLIENT-{n:02d}" for n in range(1, 6))
ROUTES = frozenset({
    "route_login", "route_profile", "route_results",
    "route_registration", "route_records", "route_export", "route_admin",
    "route_dashboard", "route_course", "route_notifications", "route_search", "route_documents",
})
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
INDICATORS = frozenset({
    "traversal_marker", "sql_injection_marker",
    "script_injection_marker", "malformed_encoding_marker",
})
ROLES = frozenset({"student", "staff", "support", "administrator"})
DATA_CLASSES = frozenset({
    "profile", "academic_record", "result_record",
    "registration_record", "aggregate_report",
})
COUNT_BUCKETS = frozenset({1, 10, 100, 1000, 10000})
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_EXPORT_REF = re.compile(r"SIMEXPORT-(?!0000)[0-9]{4}\Z")


class WebApiDataContractError(ValueError):
    """Raised when a Priority 2 event or batch violates its strict contract."""


def _exact_keys(event: dict[str, Any], expected: frozenset[str]) -> None:
    if set(event) != expected:
        raise WebApiDataContractError("Event fields do not match the selected event contract")


def _enum(value: Any, allowed: frozenset[str], field: str) -> None:
    if not isinstance(value, str) or value not in allowed:
        raise WebApiDataContractError(f"{field} is not an allowed value")


def _reference(value: Any, allowed: frozenset[str], field: str) -> None:
    _enum(value, allowed, field)


def _status_code(value: Any) -> None:
    if type(value) is not int or not 100 <= value <= 599:
        raise WebApiDataContractError("status_code must be an integer from 100 through 599")


def _count_bucket(value: Any) -> None:
    if type(value) is not int or value not in COUNT_BUCKETS:
        raise WebApiDataContractError("record_count_bucket is not an allowed integer bucket")


def _timestamp(value: Any) -> None:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise WebApiDataContractError("timestamp must use canonical UTC seconds")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise WebApiDataContractError("timestamp is not a valid UTC calendar value") from None


def normalize_web_api_data_event(event: Any) -> dict[str, Any]:
    """Validate one event without coercion or accepting free-form data."""
    if not isinstance(event, dict):
        raise WebApiDataContractError("Event must be an object")
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
        raise WebApiDataContractError("event_type is not supported")
    expected = COMMON_FIELDS | EVENT_FIELDS[event_type]
    _exact_keys(event, expected)

    if not isinstance(event["event_id"], str) or not _EVENT_ID.fullmatch(event["event_id"]):
        raise WebApiDataContractError("event_id is invalid")
    if type(event["event_version"]) is not int or event["event_version"] != EVENT_VERSION:
        raise WebApiDataContractError("event_version must be the exact supported integer")
    _timestamp(event["timestamp"])
    if event["simulated"] is not True:
        raise WebApiDataContractError("Only explicitly simulated events are accepted")
    _reference(event["simulated_source_id"], SOURCES, "simulated_source_id")

    if event_type == "web_request_observed":
        _reference(event["actor_ref"], USERS, "actor_ref")
        _reference(event["route_template_id"], ROUTES, "route_template_id")
        _enum(event["method"], METHODS, "method")
        _status_code(event["status_code"])
        indicators = event["indicator_codes"]
        if not isinstance(indicators, list) or len(indicators) > 4:
            raise WebApiDataContractError("indicator_codes must be a list of at most four values")
        if any(not isinstance(item, str) or item not in INDICATORS for item in indicators):
            raise WebApiDataContractError("indicator_codes contains an unsupported value")
        if len(indicators) != len(set(indicators)):
            raise WebApiDataContractError("indicator_codes must not contain duplicates")
        _enum(event["method_policy_result"], frozenset({"allowed", "disallowed"}), "method_policy_result")

    elif event_type == "api_request_observed":
        _reference(event["client_ref"], CLIENTS, "client_ref")
        _reference(event["route_template_id"], ROUTES, "route_template_id")
        _enum(event["method"], METHODS, "method")
        _status_code(event["status_code"])
        _enum(event["authn_result"], frozenset({"success", "failed"}), "authn_result")
        _enum(event["authz_result"], frozenset({"allowed", "denied", "not_applicable"}), "authz_result")
        _enum(event["rate_limit_result"], frozenset({"allowed", "limited", "not_applicable"}), "rate_limit_result")
        if event["authn_result"] == "failed":
            if event["authz_result"] != "not_applicable" or event["rate_limit_result"] != "not_applicable":
                raise WebApiDataContractError("Failed API authentication requires not_applicable downstream decisions")
        else:
            if event["authz_result"] == "not_applicable":
                raise WebApiDataContractError("Successful API authentication requires an authorization decision")
            if event["rate_limit_result"] == "limited" and event["authz_result"] == "allowed":
                raise WebApiDataContractError("A limited API request cannot have an allowed authorization result")

    elif event_type == "data_access_observed":
        _reference(event["actor_ref"], USERS, "actor_ref")
        _enum(event["actor_role"], ROLES, "actor_role")
        _reference(event["resource_owner_ref"], USERS, "resource_owner_ref")
        _enum(event["data_class"], DATA_CLASSES, "data_class")
        _enum(event["operation"], frozenset({"read", "write"}), "operation")
        _enum(event["outcome"], frozenset({"allowed", "denied"}), "outcome")
        _count_bucket(event["record_count_bucket"])

    elif event_type == "data_export_observed":
        _reference(event["actor_ref"], USERS, "actor_ref")
        _enum(event["actor_role"], ROLES, "actor_role")
        _enum(event["data_class"], DATA_CLASSES, "data_class")
        if not isinstance(event["export_ref"], str) or not _EXPORT_REF.fullmatch(event["export_ref"]):
            raise WebApiDataContractError("export_ref is invalid")
        _enum(event["outcome"], frozenset({"allowed", "denied"}), "outcome")
        _count_bucket(event["record_count_bucket"])

    normalized = dict(event)
    if event_type == "web_request_observed":
        normalized["indicator_codes"] = list(event["indicator_codes"])
    return normalized


def normalize_web_api_data_events(events: Any) -> list[dict[str, Any]]:
    """Validate a complete batch; one invalid event rejects the entire batch."""
    if not isinstance(events, (list, tuple)) or not events:
        raise WebApiDataContractError("Events must be a non-empty list or tuple")
    normalized = [normalize_web_api_data_event(event) for event in events]
    event_ids = [event["event_id"] for event in normalized]
    if len(event_ids) != len(set(event_ids)):
        raise WebApiDataContractError("Duplicate event IDs are not accepted")
    return normalized
