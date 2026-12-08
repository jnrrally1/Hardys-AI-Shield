"""Strict, additive parser for fictional Priority 1 event-contract v2.

The existing v1 parser is intentionally not modified. This module accepts only
explicit v2 envelopes and never persists data or contacts external services.
"""
import re
from datetime import datetime
from typing import Any

from app.log_parser import VALID_USERNAMES, VALID_SIMULATED_SOURCE_IDS

COMMON_FIELDS = frozenset({
    "event_id", "event_version", "event_type", "username",
    "simulated_source_id", "timestamp", "simulated",
})
EVENT_FIELDS = {
    "session_created": frozenset({"session_ref"}),
    "session_terminated": frozenset({"session_ref"}),
    "session_expired": frozenset({"session_ref"}),
    "session_activity": frozenset({"session_ref"}),
    "role_change_attempted": frozenset({
        "request_ref", "actor_username", "target_username", "role_before",
        "role_requested", "authorization_decision",
    }),
    "role_changed": frozenset({
        "change_ref", "actor_username", "target_username", "role_before", "role_after",
    }),
    "resource_accessed": frozenset({
        "change_ref", "resource_class", "authorization_decision",
    }),
    "privileged_action": frozenset({"action_code", "actor_role", "baseline_version"}),
}
ROLES = frozenset({"student", "staff", "support", "administrator"})
RESOURCE_CLASSES = frozenset({
    "profile", "enrolment", "results", "finance", "admin_console",
})
PRIVILEGED_ACTIONS = frozenset({
    "role_assignment", "permission_update", "account_unlock", "configuration_read",
})
_SESSION_REF = re.compile(r"SIMSESSION-[a-z0-9]{8,32}\Z")
_REFERENCE = re.compile(r"SIMREF-[a-z0-9]{8,32}\Z")
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _utc(value: Any) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ValueError("Event timestamp must use canonical UTC format")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("Event timestamp is invalid") from None


def normalize_v2_event(event: Any) -> dict[str, Any]:
    """Validate one v2 event against its exact event-specific schema."""
    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")
    event_type = event.get("event_type")
    if not isinstance(event_type, str) or event_type not in EVENT_FIELDS:
        raise ValueError("Event type is not supported by contract v2")
    if set(event) != COMMON_FIELDS | EVENT_FIELDS[event_type]:
        raise ValueError("Event fields do not match the contract v2 schema")
    if type(event["event_version"]) is not int or event["event_version"] != 2:
        raise ValueError("Event version must be integer 2")
    if event["simulated"] is not True:
        raise ValueError("Only explicitly simulated events are accepted")
    if not isinstance(event["event_id"], str) or not _EVENT_ID.fullmatch(event["event_id"]):
        raise ValueError("Event ID is invalid")
    if not isinstance(event["username"], str) or event["username"] not in VALID_USERNAMES:
        raise ValueError("Username must be a documented fictional test account")
    if not isinstance(event["simulated_source_id"], str) or event["simulated_source_id"] not in VALID_SIMULATED_SOURCE_IDS:
        raise ValueError("Simulated source ID is invalid")
    _utc(event["timestamp"])

    for field, pattern, message in (
        ("session_ref", _SESSION_REF, "Session reference is invalid"),
        ("request_ref", _REFERENCE, "Request reference is invalid"),
        ("change_ref", _REFERENCE, "Change reference is invalid"),
    ):
        if field in event and (
            not isinstance(event[field], str) or not pattern.fullmatch(event[field])
        ):
            raise ValueError(message)

    for field in ("actor_username", "target_username"):
        if field in event and (
            not isinstance(event[field], str) or event[field] not in VALID_USERNAMES
        ):
            raise ValueError("Actor or target must be a documented fictional account")
    if "target_username" in event and event["username"] != event["target_username"]:
        raise ValueError("Event username must match its target account")
    if "actor_role" in event and (
        not isinstance(event["actor_role"], str) or event["actor_role"] not in ROLES
    ):
        raise ValueError("Role value is not allowlisted")
    for field in ("role_before", "role_requested", "role_after"):
        if field in event and (
            not isinstance(event[field], str) or event[field] not in ROLES
        ):
            raise ValueError("Role value is not allowlisted")
    if "authorization_decision" in event and (
        not isinstance(event["authorization_decision"], str)
        or event["authorization_decision"] not in {"allowed", "denied"}
    ):
        raise ValueError("Authorization decision is invalid")
    if "resource_class" in event and (
        not isinstance(event["resource_class"], str)
        or event["resource_class"] not in RESOURCE_CLASSES
    ):
        raise ValueError("Resource class is not allowlisted")
    if "action_code" in event and (
        not isinstance(event["action_code"], str)
        or event["action_code"] not in PRIVILEGED_ACTIONS
    ):
        raise ValueError("Privileged action code is not allowlisted")
    if "role_after" in event and event["role_before"] == event["role_after"]:
        raise ValueError("A completed role change must change the role")
    if "role_requested" in event and event["role_before"] == event["role_requested"]:
        raise ValueError("A role-change request must request a different role")
    if "baseline_version" in event and (
        type(event["baseline_version"]) is not int or event["baseline_version"] != 1
    ):
        raise ValueError("Baseline version must be integer 1")
    return dict(event)


def normalize_v2_events(events: Any) -> list[dict[str, Any]]:
    """Validate a v2-only batch and its session lifecycle relationships."""
    if not isinstance(events, (list, tuple)):
        raise ValueError("Events must be a list or tuple")
    normalized = [normalize_v2_event(event) for event in events]
    ids = [event["event_id"] for event in normalized]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate event IDs are not accepted")

    session_events: dict[str, list[dict[str, Any]]] = {}
    session_owners: dict[str, str] = {}
    unique_references: set[tuple[str, str]] = set()
    for event in normalized:
        if event["event_type"] == "role_change_attempted":
            reference_key = ("request_ref", event["request_ref"])
            if reference_key in unique_references:
                raise ValueError("Duplicate role-change request reference")
            unique_references.add(reference_key)
        if event["event_type"] == "role_changed":
            reference_key = ("change_ref", event["change_ref"])
            if reference_key in unique_references:
                raise ValueError("Duplicate completed role-change reference")
            unique_references.add(reference_key)
        if "session_ref" not in event:
            continue
        ref = event["session_ref"]
        owner = session_owners.setdefault(ref, event["username"])
        if owner != event["username"]:
            raise ValueError("Session reference cannot be shared across accounts")
        session_events.setdefault(ref, []).append(event)

    for ref, records in session_events.items():
        ordered = sorted(records, key=lambda e: (e["timestamp"], e["event_id"]))
        created = [e for e in ordered if e["event_type"] == "session_created"]
        endings = [e for e in ordered if e["event_type"] in {"session_terminated", "session_expired"}]
        if len(created) != 1:
            raise ValueError("Each session reference requires exactly one creation event")
        created_at = _utc(created[0]["timestamp"])
        if any(_utc(e["timestamp"]) <= created_at for e in ordered if e is not created[0]):
            raise ValueError("Session events must occur strictly after creation")
        if len(endings) > 1:
            raise ValueError("A session may have only one terminal event")
    return normalized
