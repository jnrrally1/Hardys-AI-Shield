"""Deterministic classifier for sanitized, synthetic web-request features.

This module deliberately does not accept raw request lines, URLs, headers,
cookies, tokens, payloads, IP addresses, or personal data. An upstream parser
must reduce synthetic input to the allowlisted categorical feature codes below.
The classifier maps those neutral observations into Priority 2 v3 pattern_codes.
"""
from typing import Any

from app.event_contract_v3 import normalize_v3_event

# These are observations emitted by a future approved parser, not attack labels.
# They intentionally contain no submitted strings or request content.
FEATURE_CODES = frozenset({
    "quote_delimiter_observed",
    "boolean_operator_pair_observed",
    "script_tag_context_observed",
    "event_handler_attribute_observed",
    "parent_directory_segment_observed",
    "include_target_shape_observed",
    "shell_control_operator_observed",
    "shell_substitution_shape_observed",
    "invalid_percent_encoding_observed",
})

_INPUT_FIELDS = frozenset({
    "event_id", "username", "simulated_source_id", "timestamp", "simulated", "request_ref",
    "endpoint_class", "http_method", "path_class", "origin_class",
    "csrf_decision", "request_shape", "response_class", "feature_codes",
})


class RequestClassificationError(ValueError):
    """A sanitized request feature record cannot be safely classified."""


def classify_synthetic_request(record: Any) -> dict[str, Any]:
    """Convert one exact synthetic feature record into a validated v3 event.

    Classification is intentionally conservative:
    - SQLi requires both quote-delimiter and boolean-operator observations.
    - Command injection requires both shell-control and substitution shapes.
    - Other indicators require their corresponding structural observation.

    The input must already be sanitized categorical metadata. This is not a
    raw-log parser and must not be connected to live systems.
    """
    if not isinstance(record, dict) or set(record) != _INPUT_FIELDS:
        raise RequestClassificationError(
            "Request feature fields do not match the sanitized classifier contract"
        )
    if record.get("simulated") is not True:
        raise RequestClassificationError("Only explicitly synthetic records are accepted")
    features = record["feature_codes"]
    if (not isinstance(features, list)
            or any(not isinstance(code, str) or code not in FEATURE_CODES
                   for code in features)
            or len(features) != len(set(features))):
        raise RequestClassificationError("Request feature codes are invalid")

    observed = set(features)
    patterns = []
    if {"quote_delimiter_observed", "boolean_operator_pair_observed"} <= observed:
        patterns.append("sqli")
    if ({"script_tag_context_observed", "event_handler_attribute_observed"}
            & observed):
        patterns.append("xss")
    if "parent_directory_segment_observed" in observed:
        patterns.append("path_traversal")
    if "include_target_shape_observed" in observed:
        patterns.append("file_inclusion")
    if {"shell_control_operator_observed", "shell_substitution_shape_observed"} <= observed:
        patterns.append("command_injection")
    if "invalid_percent_encoding_observed" in observed:
        patterns.append("malformed")

    event = {
        "event_id": record["event_id"],
        "event_version": 3,
        "event_type": "web_request_observed",
        "username": record["username"],
        "simulated_source_id": record["simulated_source_id"],
        "timestamp": record["timestamp"],
        "simulated": True,
        "request_ref": record["request_ref"],
        "endpoint_class": record["endpoint_class"],
        "http_method": record["http_method"],
        "path_class": record["path_class"],
        "pattern_codes": patterns,
        "origin_class": record["origin_class"],
        "csrf_decision": record["csrf_decision"],
        "request_shape": (
            "malformed" if "invalid_percent_encoding_observed" in observed
            else record["request_shape"]
        ),
        "response_class": record["response_class"],
    }
    try:
        return normalize_v3_event(event)
    except (KeyError, TypeError, ValueError):
        raise RequestClassificationError(
            "Sanitized request metadata does not satisfy event contract v3"
        ) from None


def classify_synthetic_requests(records: Any) -> list[dict[str, Any]]:
    """Classify a non-empty batch and reject duplicate event/request references."""
    if not isinstance(records, (list, tuple)) or not records:
        raise RequestClassificationError("A non-empty synthetic request batch is required")
    events = [classify_synthetic_request(record) for record in records]
    event_ids = [event["event_id"] for event in events]
    request_refs = [event["request_ref"] for event in events]
    if len(event_ids) != len(set(event_ids)):
        raise RequestClassificationError("Duplicate event IDs are not accepted")
    if len(request_refs) != len(set(request_refs)):
        raise RequestClassificationError("Duplicate request references are not accepted")
    return sorted(events, key=lambda event: (event["timestamp"], event["event_id"]))
