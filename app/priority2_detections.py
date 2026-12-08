"""Isolated first-batch Priority 2 web request indicators."""

from typing import Any

from app.event_contract_v3 import normalize_v3_events
from app.priority2_rule_contract import RULES

_MESSAGES = {
    "WEB-001": "A synthetic web request carried a preclassified SQL-injection indicator; this is not proof of exploitation.",
    "WEB-002": "A synthetic web request carried a preclassified cross-site-scripting indicator; this is not proof of execution.",
    "WEB-003": "A synthetic request had a cross-site or missing origin together with a failed or missing CSRF validation decision.",
    "WEB-004": "A synthetic web request carried a preclassified path-traversal indicator; this is not proof of file access.",
    "WEB-005": "A synthetic web request carried a preclassified file-inclusion indicator; this is not proof of file inclusion.",
    "WEB-006": "A synthetic web request carried a preclassified command-injection indicator; this is not proof of command execution.",
    "WEB-007": "A synthetic web request was classified as using an unusual or nonexistent path category; this may be a probing indicator, not proof of enumeration.",
    "WEB-008": "A synthetic web request targeted an endpoint category classified as restricted; this does not establish successful access.",
    "WEB-009": "A synthetic web request used a method outside the documented synthetic endpoint-method policy.",
}


def _alert(rule_id: str, event: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rule": RULES[rule_id]["name"],
        "username": event["username"],
        "count": 1,
        "related_event_ids": [event["event_id"]],
        "detection_timestamp": event["timestamp"],
        "time_window_seconds": 1,
        "severity": RULES[rule_id]["severity"],
        "message": _MESSAGES[rule_id],
        "request_ref": event["request_ref"],
        "endpoint_class": event["endpoint_class"],
        **extra,
    }


def detect_sql_injection_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-001: one advisory finding for each request preclassified with sqli."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-001", event, pattern_code="sqli")
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed" and "sqli" in event["pattern_codes"]
    ]


def detect_xss_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-002: one advisory finding for each request preclassified with xss."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-002", event, pattern_code="xss")
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed" and "xss" in event["pattern_codes"]
    ]


def detect_csrf_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-003: require both suspicious origin context and failed/missing CSRF validation."""
    batch = normalize_v3_events(events)
    return [
        _alert(
            "WEB-003", event,
            origin_class=event["origin_class"],
            csrf_decision=event["csrf_decision"],
        )
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and event["origin_class"] in {"cross_site", "missing"}
        and event["csrf_decision"] in {"failed", "missing"}
    ]



def detect_path_traversal_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-004: one advisory finding for each request preclassified with path_traversal."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-004", event, pattern_code="path_traversal")
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and "path_traversal" in event["pattern_codes"]
    ]


def detect_file_inclusion_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-005: one advisory finding for each request preclassified with file_inclusion."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-005", event, pattern_code="file_inclusion")
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and "file_inclusion" in event["pattern_codes"]
    ]


def detect_command_injection_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-006: one advisory finding for each request preclassified with command_injection."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-006", event, pattern_code="command_injection")
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and "command_injection" in event["pattern_codes"]
    ]



_METHOD_POLICY_V1 = {
    "home": frozenset({"GET", "HEAD"}),
    "login": frozenset({"GET", "POST"}),
    "account": frozenset({"GET", "POST", "PATCH"}),
    "enrolment": frozenset({"GET", "POST"}),
    "results": frozenset({"GET"}),
    "finance": frozenset({"GET", "POST"}),
    "admin_console": frozenset({"GET", "POST", "PATCH"}),
    "upload": frozenset({"POST"}),
    "download": frozenset({"GET"}),
}
_RESTRICTED_ENDPOINTS = frozenset({"admin_console", "finance", "upload", "download"})


def detect_directory_enumeration_indicators(events: Any) -> list[dict[str, Any]]:
    """WEB-007: one advisory finding for an unusual/nonexistent path classification."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-007", event, path_class=event["path_class"])
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and event["path_class"] in {"unusual", "nonexistent"}
    ]


def detect_sensitive_endpoint_probing(events: Any) -> list[dict[str, Any]]:
    """WEB-008: one advisory finding for a restricted sensitive endpoint classification."""
    batch = normalize_v3_events(events)
    return [
        _alert("WEB-008", event, path_class="restricted")
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and event["path_class"] == "restricted"
        and event["endpoint_class"] in _RESTRICTED_ENDPOINTS
    ]


def detect_suspicious_http_method_usage(events: Any) -> list[dict[str, Any]]:
    """WEB-009: compare a synthetic request method with the version-1 endpoint policy."""
    batch = normalize_v3_events(events)
    return [
        _alert(
            "WEB-009", event,
            http_method=event["http_method"],
            method_policy_version=1,
        )
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and event["endpoint_class"] in _METHOD_POLICY_V1
        and event["http_method"] not in _METHOD_POLICY_V1[event["endpoint_class"]]
    ]
