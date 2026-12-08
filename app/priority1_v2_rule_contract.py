"""Strict alert metadata contract for Priority 1 v2 rules."""
import re
from datetime import datetime

from app.log_parser import VALID_USERNAMES
from app.event_contract_v2 import ROLES, RESOURCE_CLASSES, PRIVILEGED_ACTIONS

_RULE_FIELDS = {
    "SESSION-001": {"rule_id", "username", "count", "maximum_active_sessions",
        "related_event_ids", "detection_timestamp", "severity", "message"},
    "SESSION-002": {"rule_id", "username", "session_ref", "count",
        "related_event_ids", "detection_timestamp", "severity", "message"},
    "SESSION-003": {"rule_id", "username", "count", "minimum_lifecycle_events",
        "time_window_seconds", "related_event_ids", "detection_timestamp", "severity", "message"},
    "PRIV-001": {"rule_id", "username", "actor_username", "target_username", "count",
        "related_event_ids", "detection_timestamp", "severity", "message"},
    "PRIV-002": {"rule_id", "username", "change_ref", "count", "related_event_ids",
        "detection_timestamp", "time_window_seconds", "severity", "message"},
    "PRIV-003": {"rule_id", "username", "actor_role", "action_code", "baseline_version",
        "count", "related_event_ids", "detection_timestamp", "severity", "message"},
}
_EVENT_ID = re.compile(r"SIM-[0-9a-f]{32}-[0-9]{4}\Z")
_SESSION_REF = re.compile(r"SIMSESSION-[a-z0-9]{8,32}\Z")
_REFERENCE = re.compile(r"SIMREF-[a-z0-9]{8,32}\Z")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def validate_priority1_v2_alert(alert):
    """Validate one exact v2 alert envelope; event relationships are verified separately."""
    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary")
    rule_id = alert.get("rule_id")
    if rule_id not in _RULE_FIELDS or set(alert) != _RULE_FIELDS[rule_id]:
        raise ValueError("Alert fields do not match a supported Priority 1 v2 rule")
    if alert["username"] not in VALID_USERNAMES:
        raise ValueError("Alert account is not a documented fictional account")
    if type(alert["count"]) is not int or alert["count"] < 1:
        raise ValueError("Alert count must be a positive integer")
    if not isinstance(alert["related_event_ids"], list) or not alert["related_event_ids"]:
        raise ValueError("Alert event references must be a non-empty list")
    refs = alert["related_event_ids"]
    if any(not isinstance(x, str) or not _EVENT_ID.fullmatch(x) for x in refs) or len(refs) != len(set(refs)):
        raise ValueError("Alert event references are invalid or duplicated")
    if alert["count"] != len(refs):
        raise ValueError("Alert count does not match its event references")
    timestamp = alert["detection_timestamp"]
    if not isinstance(timestamp, str) or not _TIMESTAMP.fullmatch(timestamp):
        raise ValueError("Detection timestamp is invalid")
    try:
        datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ValueError("Detection timestamp is invalid") from None
    if not isinstance(alert["message"], str) or not alert["message"].strip():
        raise ValueError("Alert message is required")

    expected_severity = {
        "SESSION-001": "medium", "SESSION-002": "high", "SESSION-003": "low",
        "PRIV-001": "medium", "PRIV-002": "high", "PRIV-003": "medium",
    }[rule_id]
    if alert["severity"] != expected_severity:
        raise ValueError("Alert severity does not match the rule contract")

    if rule_id == "SESSION-001":
        cap = alert["maximum_active_sessions"]
        if type(cap) is not int or not 1 <= cap <= 100 or alert["count"] <= cap:
            raise ValueError("SESSION-001 threshold metadata is invalid")
    elif rule_id == "SESSION-002":
        if not isinstance(alert["session_ref"], str) or not _SESSION_REF.fullmatch(alert["session_ref"]) or alert["count"] != 2:
            raise ValueError("SESSION-002 session metadata is invalid")
    elif rule_id == "SESSION-003":
        minimum, window = alert["minimum_lifecycle_events"], alert["time_window_seconds"]
        if (type(minimum) is not int or not 2 <= minimum <= 1000
                or type(window) is not int or not 1 <= window <= 86400
                or alert["count"] < minimum):
            raise ValueError("SESSION-003 threshold metadata is invalid")
    elif rule_id == "PRIV-001":
        if (alert["count"] != 1 or alert["actor_username"] not in VALID_USERNAMES
                or alert["target_username"] != alert["username"]):
            raise ValueError("PRIV-001 actor/target metadata is invalid")
    elif rule_id == "PRIV-002":
        if (alert["count"] != 2 or not isinstance(alert["change_ref"], str)
                or not _REFERENCE.fullmatch(alert["change_ref"])):
            raise ValueError("PRIV-002 correlation metadata is invalid")
        window = alert["time_window_seconds"]
        if type(window) is not int or not 1 <= window <= 86400:
            raise ValueError("PRIV-002 time window is invalid")
    else:
        if (alert["count"] != 1 or alert["actor_role"] not in ROLES
                or alert["action_code"] not in PRIVILEGED_ACTIONS
                or type(alert["baseline_version"]) is not int
                or alert["baseline_version"] != 1):
            raise ValueError("PRIV-003 baseline metadata is invalid")
    return dict(alert)
