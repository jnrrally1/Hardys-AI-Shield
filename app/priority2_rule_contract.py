"""Versioned alert contract for the first Priority 2 web indicator batch."""

from datetime import datetime
import re
from types import MappingProxyType
from typing import Any

from app.log_parser import VALID_USERNAMES

CONTRACT_VERSION = "priority2-alert-v1"
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_REQUEST_REF = re.compile(r"SIMREF-[a-z0-9]{8,32}\Z")

_RULES = {
    "WEB-001": ("sql_injection_indicator", "medium", {"request_ref", "endpoint_class", "pattern_code"}),
    "WEB-002": ("cross_site_scripting_indicator", "medium", {"request_ref", "endpoint_class", "pattern_code"}),
    "WEB-003": ("csrf_origin_validation_indicator", "medium", {
        "request_ref", "endpoint_class", "origin_class", "csrf_decision",
    }),
    "WEB-004": ("path_traversal_indicator", "medium", {"request_ref", "endpoint_class", "pattern_code"}),
    "WEB-005": ("file_inclusion_indicator", "medium", {"request_ref", "endpoint_class", "pattern_code"}),
    "WEB-006": ("command_injection_indicator", "medium", {"request_ref", "endpoint_class", "pattern_code"}),
    "WEB-007": ("directory_enumeration_indicator", "medium", {"request_ref", "endpoint_class", "path_class"}),
    "WEB-008": ("sensitive_endpoint_probe_indicator", "medium", {"request_ref", "endpoint_class", "path_class"}),
    "WEB-009": ("suspicious_http_method_indicator", "medium", {"request_ref", "endpoint_class", "http_method", "method_policy_version"}),
}
RULES = MappingProxyType({
    key: MappingProxyType({"name": item[0], "severity": item[1], "extra_fields": frozenset(item[2])})
    for key, item in _RULES.items()
})


class Priority2ContractError(ValueError):
    """A first-batch Priority 2 alert violates its versioned contract."""


def validate_priority2_alert(rule_id: str, alert: Any) -> dict[str, Any]:
    if not isinstance(rule_id, str) or rule_id not in RULES or not isinstance(alert, dict):
        raise Priority2ContractError("Priority 2 alert is invalid")
    spec = RULES[rule_id]
    required = {
        "rule_id", "rule", "username", "count", "related_event_ids",
        "detection_timestamp", "time_window_seconds", "severity", "message",
    }
    expected = required | set(spec["extra_fields"])
    if set(alert) != expected:
        raise Priority2ContractError("Priority 2 alert fields do not match the contract")
    if alert["rule_id"] != rule_id or alert["rule"] != spec["name"]:
        raise Priority2ContractError("Priority 2 rule identity is invalid")
    if alert["severity"] != spec["severity"]:
        raise Priority2ContractError("Priority 2 severity is invalid")
    if not isinstance(alert["username"], str) or alert["username"] not in VALID_USERNAMES:
        raise Priority2ContractError("Priority 2 account is invalid")
    if type(alert["count"]) is not int or alert["count"] != 1:
        raise Priority2ContractError("Priority 2 event count must be exactly one")
    if type(alert["time_window_seconds"]) is not int or alert["time_window_seconds"] != 1:
        raise Priority2ContractError("Priority 2 event indicator window must be one second")
    try:
        datetime.strptime(alert["detection_timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        raise Priority2ContractError("Priority 2 alert timestamp is invalid") from None
    refs = alert["related_event_ids"]
    if (not isinstance(refs, list) or len(refs) != 1
            or any(not isinstance(ref, str) or not _EVENT_ID.fullmatch(ref) for ref in refs)):
        raise Priority2ContractError("Priority 2 event reference is invalid")
    if not isinstance(alert["message"], str) or not alert["message"].strip():
        raise Priority2ContractError("Priority 2 alert message is invalid")
    if not isinstance(alert["request_ref"], str) or not _REQUEST_REF.fullmatch(alert["request_ref"]):
        raise Priority2ContractError("Priority 2 request reference is invalid")
    if not isinstance(alert["endpoint_class"], str) or alert["endpoint_class"] not in {
        "home", "login", "account", "enrolment", "results", "finance",
        "admin_console", "upload", "download", "unknown",
    }:
        raise Priority2ContractError("Priority 2 endpoint class is invalid")
    pattern_by_rule = {
        "WEB-001": "sqli", "WEB-002": "xss",
        "WEB-004": "path_traversal", "WEB-005": "file_inclusion",
        "WEB-006": "command_injection",
    }
    if rule_id in pattern_by_rule:
        if alert["pattern_code"] != pattern_by_rule[rule_id]:
            raise Priority2ContractError("Priority 2 pattern code does not match the rule")
    elif rule_id == "WEB-003":
        if not isinstance(alert["origin_class"], str) or alert["origin_class"] not in {"cross_site", "missing"}:
            raise Priority2ContractError("CSRF origin class is invalid")
        if not isinstance(alert["csrf_decision"], str) or alert["csrf_decision"] not in {"failed", "missing"}:
            raise Priority2ContractError("CSRF decision is invalid")
    elif rule_id == "WEB-007":
        if not isinstance(alert["path_class"], str) or alert["path_class"] not in {"unusual", "nonexistent"}:
            raise Priority2ContractError("Directory enumeration path class is invalid")
    elif rule_id == "WEB-008":
        if not isinstance(alert["path_class"], str) or alert["path_class"] != "restricted" or alert["endpoint_class"] not in {
            "admin_console", "finance", "upload", "download",
        }:
            raise Priority2ContractError("Sensitive endpoint classification is invalid")
    elif rule_id == "WEB-009":
        method_policy = {
            "home": {"GET", "HEAD"}, "login": {"GET", "POST"},
            "account": {"GET", "POST", "PATCH"}, "enrolment": {"GET", "POST"},
            "results": {"GET"}, "finance": {"GET", "POST"},
            "admin_console": {"GET", "POST", "PATCH"},
            "upload": {"POST"}, "download": {"GET"},
        }
        if (type(alert["method_policy_version"]) is not int
                or alert["method_policy_version"] != 1
                or alert["endpoint_class"] not in method_policy
                or not isinstance(alert["http_method"], str)
                or alert["http_method"] not in {
                    "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE", "CONNECT",
                }
                or alert["http_method"] in method_policy[alert["endpoint_class"]]):
            raise Priority2ContractError("Synthetic endpoint method policy mismatch is invalid")
    return dict(alert)
