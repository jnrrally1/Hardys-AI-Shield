"""Versioned contract for the isolated Priority 1 additional-rule detectors.

This registry is additive: it does not change the original six-rule contract,
schema-v2 storage, or existing evidence verifier.
"""
from types import MappingProxyType
import re
from typing import Any

from app.log_parser import VALID_EVENT_TYPES, VALID_USERNAMES

CONTRACT_VERSION = "additional-rules-v1"
MAX_WINDOW_SECONDS = 86_400
MAX_THRESHOLD = 100
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")

_RULES = {
    "AUTH-004": {
        "name": "failed_login_burst_then_success",
        "severity": "medium",
        "event_types": frozenset({"login_failed", "login_success"}),
        "config": {"minimum_failures": (3, 1, MAX_THRESHOLD),
                   "time_window_seconds": (300, 1, MAX_WINDOW_SECONDS)},
        "explanation_code": "AUTH004_PRIOR_FAILURES_THEN_SUCCESS",
    },
    "AUTH-005": {
        "name": "multi_account_success_fanout",
        "severity": "medium",
        "event_types": frozenset({"login_success"}),
        "config": {"minimum_accounts": (3, 2, len(VALID_USERNAMES)),
                   "time_window_seconds": (300, 1, MAX_WINDOW_SECONDS)},
        "explanation_code": "AUTH005_SUCCESSFUL_ACCOUNT_FANOUT",
    },
    "AUTH-006": {
        "name": "single_account_source_fanout",
        "severity": "medium",
        "event_types": frozenset({"login_success"}),
        "config": {"minimum_sources": (3, 2, 3),
                   "time_window_seconds": (600, 1, MAX_WINDOW_SECONDS)},
        "explanation_code": "AUTH006_SUCCESSFUL_SOURCE_FANOUT",
    },
    "ACCOUNT-004": {
        "name": "recovery_request_then_login",
        "severity": "low",
        "event_types": frozenset({"password_reset_requested", "login_success"}),
        "config": {"time_window_seconds": (1800, 1, MAX_WINDOW_SECONDS)},
        "explanation_code": "ACCOUNT004_RECOVERY_REQUEST_LOGIN_SEQUENCE",
    },
    "ACCOUNT-005": {
        "name": "multi_account_lockout_wave",
        "severity": "medium",
        "event_types": frozenset({"account_locked"}),
        "config": {"minimum_accounts": (3, 2, len(VALID_USERNAMES)),
                   "time_window_seconds": (300, 1, MAX_WINDOW_SECONDS)},
        "explanation_code": "ACCOUNT005_MULTI_ACCOUNT_LOCKOUT_WAVE",
    },
    "ACCOUNT-006": {
        "name": "cross_source_recovery_fanout",
        "severity": "low",
        "event_types": frozenset({"password_reset_requested"}),
        "config": {"minimum_sources": (3, 2, 3),
                   "time_window_seconds": (3600, 1, MAX_WINDOW_SECONDS)},
        "explanation_code": "ACCOUNT006_CROSS_SOURCE_RECOVERY_FANOUT",
    },
}

RULES = MappingProxyType({
    rule_id: MappingProxyType({
        **spec,
        "event_types": frozenset(spec["event_types"]),
        "config": MappingProxyType(dict(spec["config"])),
    })
    for rule_id, spec in _RULES.items()
})


class AdditionalRuleContractError(ValueError):
    """A Priority 1 additional-rule contract value is invalid."""


def get_rule_spec(rule_id: str) -> Any:
    """Return an immutable specification for a supported additional rule."""
    try:
        return RULES[rule_id]
    except (KeyError, TypeError):
        raise AdditionalRuleContractError("Unsupported additional rule ID") from None


def validate_rule_configuration(rule_id: str, configuration: Any) -> dict[str, int]:
    """Validate exact config keys and bounded integer values for one rule."""
    spec = get_rule_spec(rule_id)
    fields = spec["config"]
    if not isinstance(configuration, dict) or set(configuration) != set(fields):
        raise AdditionalRuleContractError("Rule configuration fields do not match the contract")
    validated = {}
    for field, (default, minimum, maximum) in fields.items():
        value = configuration[field]
        if type(value) is not int or not minimum <= value <= maximum:
            raise AdditionalRuleContractError(f"Invalid rule configuration field: {field}")
        validated[field] = value
    return validated


def validate_additional_alert(rule_id: str, alert: Any) -> dict[str, Any]:
    """Validate the common alert envelope without trusting detector prose."""
    spec = get_rule_spec(rule_id)
    if not isinstance(alert, dict) or alert.get("rule_id") != rule_id:
        raise AdditionalRuleContractError("Alert rule identity is invalid")
    required = {
        "rule_id", "rule", "username", "count", "related_event_ids",
        "detection_timestamp", "time_window_seconds", "severity", "message",
    }
    allowed = required | {
        "minimum_failures", "minimum_accounts", "minimum_sources",
        "distinct_account_count", "distinct_source_count", "simulated_source_id",
    }
    if not required.issubset(alert) or set(alert) - allowed:
        raise AdditionalRuleContractError("Alert fields do not match the additional-rule envelope")
    if alert["rule"] != spec["name"] or alert["severity"] != spec["severity"]:
        raise AdditionalRuleContractError("Alert name or severity does not match the registry")
    if not isinstance(alert["username"], str) or alert["username"] not in VALID_USERNAMES:
        raise AdditionalRuleContractError("Alert account is not a documented fictional account")
    if type(alert["count"]) is not int or alert["count"] < 1:
        raise AdditionalRuleContractError("Alert count is invalid")
    if type(alert["time_window_seconds"]) is not int or not 1 <= alert["time_window_seconds"] <= MAX_WINDOW_SECONDS:
        raise AdditionalRuleContractError("Alert time window is invalid")
    timestamp = alert["detection_timestamp"]
    if not isinstance(timestamp, str) or len(timestamp) != 20 or not timestamp.endswith("Z"):
        raise AdditionalRuleContractError("Alert timestamp is invalid")
    from datetime import datetime
    try:
        datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise AdditionalRuleContractError("Alert timestamp is invalid") from None
    refs = alert["related_event_ids"]
    if (not isinstance(refs, list) or not refs
            or any(not isinstance(ref, str) or not _EVENT_ID.fullmatch(ref) for ref in refs)
            or len(refs) != len(set(refs))):
        raise AdditionalRuleContractError("Alert event references are invalid")
    if not isinstance(alert["message"], str) or not alert["message"].strip():
        raise AdditionalRuleContractError("Alert message is invalid")
    return dict(alert)
