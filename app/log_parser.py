"""Strict validation for the six-field fictional simulated event contract."""

import re
from datetime import datetime
from typing import Any

REQUIRED_FIELDS = (
    "event_id",
    "username",
    "event_type",
    "simulated_source_id",
    "timestamp",
    "simulated",
)
VALID_EVENT_TYPES = frozenset({
    "login_failed",
    "login_success",
    "mfa_failed",
    "password_reset_requested",
    "account_locked",
})
VALID_USERNAMES = frozenset(f"fictional_user_{number:02d}" for number in range(1, 6))
VALID_SIMULATED_SOURCE_IDS = frozenset(f"sim_src_{number:02d}" for number in range(1, 4))
_EVENT_ID_PATTERN = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_UTC_TIMESTAMP_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _validate_utc_timestamp(value: Any) -> None:
    if not isinstance(value, str) or not _UTC_TIMESTAMP_PATTERN.fullmatch(value):
        raise ValueError("Event timestamp must use canonical UTC format")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("Event timestamp is invalid") from None


def normalize_event(event: Any) -> dict[str, Any]:
    """Validate one event; errors never include submitted event values."""
    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")
    if set(event) != set(REQUIRED_FIELDS):
        raise ValueError("Event fields do not match the simulated event contract")

    text_fields = ("event_id", "username", "event_type", "simulated_source_id", "timestamp")
    if any(not isinstance(event[field], str) for field in text_fields):
        raise ValueError("Event contains a field with an invalid type")
    if event["simulated"] is not True:
        raise ValueError("Only explicitly simulated events are accepted")
    if not _EVENT_ID_PATTERN.fullmatch(event["event_id"]):
        raise ValueError("Event ID is invalid")
    username = event["username"].strip().casefold()
    if username not in VALID_USERNAMES:
        raise ValueError("Username must be a documented fictional test account")
    if event["event_type"] not in VALID_EVENT_TYPES:
        raise ValueError("Event type is not supported")
    if event["simulated_source_id"] not in VALID_SIMULATED_SOURCE_IDS:
        raise ValueError("Simulated source ID is invalid")
    _validate_utc_timestamp(event["timestamp"])
    normalized = dict(event)
    normalized["username"] = username
    return normalized


def normalize_events(events: Any) -> list[dict[str, Any]]:
    """Validate an event batch and reject duplicate IDs before processing."""
    if not isinstance(events, (list, tuple)):
        raise ValueError("Events must be a list or tuple")
    normalized = [normalize_event(event) for event in events]
    event_ids = [event["event_id"] for event in normalized]
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("Duplicate event IDs are not accepted")
    return normalized
