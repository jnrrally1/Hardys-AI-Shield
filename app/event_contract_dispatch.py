"""Explicit event-contract dispatcher for isolated v1 and v2 synthetic batches."""

from typing import Any

from app.log_parser import normalize_events
from app.event_contract_v2 import normalize_v2_events


class EventContractDispatchError(ValueError):
    """An event batch is empty, mixed-version, or has an unsupported version."""


def normalize_versioned_events(events: Any) -> dict[str, Any]:
    """Select exactly one strict parser; never coerce or mix contract versions."""
    if not isinstance(events, (list, tuple)) or not events:
        raise EventContractDispatchError("A non-empty event batch is required")
    if any(not isinstance(event, dict) for event in events):
        raise EventContractDispatchError("Every event must be an object")

    has_version = ["event_version" in event for event in events]
    if any(has_version) and not all(has_version):
        raise EventContractDispatchError("Mixed event contract versions are not accepted")
    if all(has_version):
        if any(type(event["event_version"]) is not int or event["event_version"] != 2 for event in events):
            raise EventContractDispatchError("Unsupported event contract version")
        try:
            normalized = normalize_v2_events(events)
        except ValueError:
            raise EventContractDispatchError("Event batch does not match contract v2") from None
        return {"event_contract_version": "v2", "events": normalized}

    try:
        normalized = normalize_events(events)
    except ValueError:
        raise EventContractDispatchError("Event batch does not match contract v1") from None
    return {"event_contract_version": "v1", "events": normalized}
