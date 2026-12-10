"""Versioned alert contract for Priority 1 event-contract v2 findings."""

import re
from datetime import datetime
from types import MappingProxyType
from typing import Any

from app.log_parser import VALID_USERNAMES

CONTRACT_VERSION = "additional-rules-v2"
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_SESSION_REF = re.compile(r"SIMSESSION-[a-z0-9]{8,32}\Z")
_CHANGE_REF = re.compile(r"SIMREF-[a-z0-9]{8,32}\Z")

_SPECS = {
    "SESSION-001": ("concurrent_synthetic_sessions", "medium", {
        "active_session_count", "maximum_active_sessions",
    }),
    "SESSION-002": ("activity_after_session_expiry", "high", {"session_ref"}),
    "SESSION-003": ("synthetic_session_churn", "low", {
        "churned_session_count", "minimum_sessions",
    }),
    "PRIV-001": ("denied_privilege_change_attempt", "medium", {
        "actor_username", "role_before", "role_requested", "authorization_decision",
    }),
    "PRIV-002": ("role_change_then_allowed_resource_access", "medium", {
        "change_ref", "role_before", "role_after", "resource_class",
    }),
    "PRIV-003": ("privileged_action_outside_baseline", "medium", {
        "actor_role", "action_code", "baseline_version",
    }),
}
RULES = MappingProxyType({
    key: MappingProxyType({"name": value[0], "severity": value[1],
                           "extra_fields": frozenset(value[2])})
    for key, value in _SPECS.items()
})


class AdditionalV2ContractError(ValueError):
    """A v2 additional-rule configuration or alert violates its contract."""


def validate_v2_configuration(rule_id: str, configuration: Any) -> dict[str, int]:
    if not isinstance(rule_id, str) or rule_id not in RULES or not isinstance(configuration, dict):
        raise AdditionalV2ContractError("Rule configuration is invalid")
    if rule_id in {"SESSION-001"}:
        expected = {"maximum_active_sessions"}
        bounds = {"maximum_active_sessions": (1, 100)}
    elif rule_id == "SESSION-003":
        expected = {"minimum_sessions", "time_window_seconds"}
        bounds = {"minimum_sessions": (1, 100), "time_window_seconds": (1, 86_400)}
    else:
        expected, bounds = set(), {}
    if set(configuration) != expected:
        raise AdditionalV2ContractError("Rule configuration fields do not match the contract")
    result = {}
    for key, (minimum, maximum) in bounds.items():
        value = configuration[key]
        if type(value) is not int or not minimum <= value <= maximum:
            raise AdditionalV2ContractError("Rule configuration value is invalid")
        result[key] = value
    return result


def validate_v2_alert(rule_id: str, alert: Any) -> dict[str, Any]:
    if not isinstance(rule_id, str) or rule_id not in RULES or not isinstance(alert, dict):
        raise AdditionalV2ContractError("Alert is invalid")
    spec = RULES[rule_id]
    required = {
        "rule_id", "username", "related_event_ids", "detection_timestamp",
        "time_window_seconds", "severity", "message",
    }
    expected = required | {"rule"} | set(spec["extra_fields"])
    if set(alert) != expected:
        raise AdditionalV2ContractError("Alert fields do not match the v2 contract")
    if alert["rule_id"] != rule_id or alert["rule"] != spec["name"]:
        raise AdditionalV2ContractError("Alert rule identity is invalid")
    if alert["severity"] != spec["severity"]:
        raise AdditionalV2ContractError("Alert severity is invalid")
    if not isinstance(alert["username"], str) or alert["username"] not in VALID_USERNAMES:
        raise AdditionalV2ContractError("Alert account is invalid")
    if type(alert["time_window_seconds"]) is not int or not 1 <= alert["time_window_seconds"] <= 86_400:
        raise AdditionalV2ContractError("Alert time window is invalid")
    if not isinstance(alert["detection_timestamp"], str):
        raise AdditionalV2ContractError("Alert timestamp is invalid")
    try:
        datetime.strptime(alert["detection_timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise AdditionalV2ContractError("Alert timestamp is invalid") from None
    refs = alert["related_event_ids"]
    if (not isinstance(refs, list) or not refs
            or any(not isinstance(ref, str) or not _EVENT_ID.fullmatch(ref) for ref in refs)
            or len(refs) != len(set(refs))):
        raise AdditionalV2ContractError("Alert event references are invalid")
    if not isinstance(alert["message"], str) or not alert["message"].strip():
        raise AdditionalV2ContractError("Alert message is invalid")
    for key in ("active_session_count", "maximum_active_sessions",
                "churned_session_count", "minimum_sessions", "baseline_version"):
        if key in alert and (type(alert[key]) is not int or alert[key] < 1):
            raise AdditionalV2ContractError("Alert integer metadata is invalid")
    if "baseline_version" in alert and alert["baseline_version"] != 1:
        raise AdditionalV2ContractError("Only synthetic baseline version 1 is supported")
    if ("active_session_count" in alert
            and alert["active_session_count"] <= alert["maximum_active_sessions"]):
        raise AdditionalV2ContractError("Concurrent session count must exceed its configured limit")
    if ("churned_session_count" in alert
            and alert["churned_session_count"] < alert["minimum_sessions"]):
        raise AdditionalV2ContractError("Session churn count must meet its configured threshold")
    for key in ("actor_username",):
        if key in alert and (not isinstance(alert[key], str) or alert[key] not in VALID_USERNAMES):
            raise AdditionalV2ContractError("Alert actor is invalid")
    for key in ("role_before", "role_after", "role_requested", "actor_role"):
        if key in alert and (not isinstance(alert[key], str) or alert[key] not in {"student", "staff", "support", "administrator"}):
            raise AdditionalV2ContractError("Alert role is invalid")
    if "authorization_decision" in alert and alert["authorization_decision"] != "denied":
        raise AdditionalV2ContractError("Alert decision is invalid")
    if "session_ref" in alert and (not isinstance(alert["session_ref"], str) or not _SESSION_REF.fullmatch(alert["session_ref"])):
        raise AdditionalV2ContractError("Alert session reference is invalid")
    if "change_ref" in alert and (not isinstance(alert["change_ref"], str) or not _CHANGE_REF.fullmatch(alert["change_ref"])):
        raise AdditionalV2ContractError("Alert change reference is invalid")
    if "resource_class" in alert and (not isinstance(alert["resource_class"], str) or alert["resource_class"] not in {"profile", "enrolment", "results", "finance", "admin_console"}):
        raise AdditionalV2ContractError("Alert resource class is invalid")
    if "action_code" in alert and (not isinstance(alert["action_code"], str) or alert["action_code"] not in {"role_assignment", "permission_update", "account_unlock", "configuration_read"}):
        raise AdditionalV2ContractError("Alert action code is invalid")
    return dict(alert)
