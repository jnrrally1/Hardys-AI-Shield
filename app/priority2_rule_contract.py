"""Versioned alert contract for the first Priority 2 web indicator batch."""

from datetime import datetime
import re
from types import MappingProxyType
from typing import Any

from app.log_parser import VALID_USERNAMES, VALID_SIMULATED_SOURCE_IDS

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
    "WEB-010": ("malformed_request_anomaly", "medium", {"request_ref", "endpoint_class", "request_shape", "response_class"}),
    "API-001": ("excessive_api_requests", "medium", {"request_ref", "endpoint_class", "simulated_source_id", "minimum_count"}),
    "API-002": ("api_endpoint_enumeration", "medium", {"request_ref", "endpoint_class", "simulated_source_id", "distinct_endpoint_count", "endpoint_classes", "minimum_endpoints"}),
    "API-003": ("api_authorization_denial_burst", "medium", {"request_ref", "endpoint_class", "simulated_source_id", "minimum_count"}),
    "API-004": ("synthetic_token_reference_reuse", "medium", {"request_ref", "endpoint_class", "token_ref", "distinct_username_count", "distinct_source_count", "minimum_distinct_usernames", "minimum_distinct_sources", "usernames", "simulated_source_ids"}),
    "API-005": ("api_role_privilege_violation", "medium", {"request_ref", "endpoint_class", "actor_role", "target_username", "authorization_decision", "policy_version"}),
    "API-006": ("api_parameter_manipulation_anomaly", "medium", {"request_ref", "endpoint_class", "parameter_profile"}),
    "API-007": ("api_response_anomaly", "medium", {"request_ref", "endpoint_class", "response_class"}),
    "API-008": ("api_account_switching", "medium", {"request_ref", "endpoint_class", "simulated_source_id", "distinct_target_count", "target_usernames", "minimum_targets"}),
    "API-009": ("api_rate_limit_violations", "medium", {"request_ref", "endpoint_class", "simulated_source_id", "minimum_count"}),
    "API-010": ("api_authentication_bypass_indicator", "medium", {"request_ref", "endpoint_class", "authentication_decision", "authorization_decision"}),
    "DATA-001": ("excessive_data_record_access", "medium", {"operation_ref", "record_category", "simulated_source_id", "record_count_total", "minimum_record_count"}),
    "DATA-002": ("bulk_data_extraction_indicator", "medium", {"operation_ref", "record_category", "simulated_source_id", "record_count_total", "minimum_record_count"}),
    "DATA-003": ("sensitive_data_access_indicator", "medium", {"operation_ref", "record_category", "sensitivity", "owner_username", "authorization_decision"}),
    "DATA-004": ("unusual_download_activity", "medium", {"operation_ref", "record_category", "simulated_source_id", "minimum_count"}),
    "DATA-005": ("repeated_export_activity", "medium", {"operation_ref", "record_category", "simulated_source_id", "minimum_count"}),
    "DATA-006": ("unauthorized_data_modification_attempt", "medium", {"operation_ref", "record_category", "owner_username", "authorization_decision"}),
    "DATA-007": ("data_deletion_anomaly", "medium", {"operation_ref", "record_category", "simulated_source_id", "minimum_count"}),
    "DATA-008": ("unusual_data_access_timing", "medium", {"operation_ref", "record_category", "owner_username", "authorization_decision", "access_time_profile", "time_baseline_ref"}),
    "DATA-009": ("cross_account_data_access", "medium", {"operation_ref", "record_category", "owner_username", "authorization_decision"}),
    "DATA-010": ("data_access_followed_by_export", "medium", {"operation_ref", "record_category", "simulated_source_id", "data_flow_ref", "export_ref"}),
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
    aggregate_rules = {"API-001", "API-002", "API-003", "API-004", "API-008", "API-009", "DATA-001", "DATA-002", "DATA-004", "DATA-005", "DATA-007", "DATA-010"}
    refs = alert["related_event_ids"]
    if not isinstance(refs, list) or not refs:
        raise Priority2ContractError("Priority 2 event references are invalid")
    if any(not isinstance(ref, str) or not _EVENT_ID.fullmatch(ref) for ref in refs):
        raise Priority2ContractError("Priority 2 event reference is invalid")
    if len(refs) != len(set(refs)):
        raise Priority2ContractError("Priority 2 event references must be unique")
    if rule_id in aggregate_rules:
        if type(alert["count"]) is not int or alert["count"] < (1 if rule_id in {"DATA-001", "DATA-002"} else 2) or alert["count"] != len(refs):
            raise Priority2ContractError("Priority 2 aggregate count is invalid")
        if (type(alert["time_window_seconds"]) is not int
                or not 1 <= alert["time_window_seconds"] <= 3600):
            raise Priority2ContractError("Priority 2 aggregate window is invalid")
        if rule_id != "API-004" and (
            not isinstance(alert["simulated_source_id"], str)
            or alert["simulated_source_id"] not in VALID_SIMULATED_SOURCE_IDS
        ):
            raise Priority2ContractError("Priority 2 simulated source is invalid")
        if rule_id in {"API-001", "API-003", "API-009", "DATA-005", "DATA-007"}:
            if (type(alert["minimum_count"]) is not int
                    or not 2 <= alert["minimum_count"] <= 10_000
                    or alert["count"] < alert["minimum_count"]):
                raise Priority2ContractError("Aggregate threshold metadata is invalid")
        elif rule_id == "API-004":
            usernames = alert["usernames"]
            sources = alert["simulated_source_ids"]
            if (not isinstance(alert["token_ref"], str)
                    or not re.fullmatch(r"SIMTOKEN-[a-z0-9]{8,32}", alert["token_ref"])
                    or type(alert["minimum_distinct_usernames"]) is not int
                    or not 2 <= alert["minimum_distinct_usernames"] <= 5
                    or type(alert["minimum_distinct_sources"]) is not int
                    or not 2 <= alert["minimum_distinct_sources"] <= 3
                    or not isinstance(usernames, list)
                    or any(not isinstance(value, str) or value not in VALID_USERNAMES for value in usernames)
                    or len(usernames) != len(set(usernames))
                    or usernames != sorted(usernames)
                    or not isinstance(sources, list)
                    or any(not isinstance(value, str) or value not in VALID_SIMULATED_SOURCE_IDS for value in sources)
                    or len(sources) != len(set(sources))
                    or sources != sorted(sources)
                    or type(alert["distinct_username_count"]) is not int
                    or alert["distinct_username_count"] != len(usernames)
                    or type(alert["distinct_source_count"]) is not int
                    or alert["distinct_source_count"] != len(sources)
                    or alert["username"] != (usernames[0] if usernames else None)
                    or (len(usernames) < alert["minimum_distinct_usernames"]
                        and len(sources) < alert["minimum_distinct_sources"])):
                raise Priority2ContractError("Synthetic token-reference reuse metadata is invalid")
        elif rule_id in {"DATA-001", "DATA-002"}:
            if (type(alert["record_count_total"]) is not int
                    or not 1 <= alert["record_count_total"] <= 10_000_000
                    or type(alert["minimum_record_count"]) is not int
                    or not 1 <= alert["minimum_record_count"] <= 1_000_000
                    or alert["record_count_total"] < alert["minimum_record_count"]
                    or not isinstance(alert["record_category"], str)
                    or alert["record_category"] not in {"profile", "enrolment", "results", "finance", "identity"}):
                raise Priority2ContractError("DATA-001 aggregate metadata is invalid")
        elif rule_id == "DATA-010":
            if (alert["count"] != 2
                    or type(alert["time_window_seconds"]) is not int
                    or not 1 <= alert["time_window_seconds"] <= 600
                    or not isinstance(alert["data_flow_ref"], str)
                    or not _REQUEST_REF.fullmatch(alert["data_flow_ref"])
                    or not isinstance(alert["export_ref"], str)
                    or not _REQUEST_REF.fullmatch(alert["export_ref"])):
                raise Priority2ContractError("DATA-010 access/export correlation metadata is invalid")
        elif rule_id == "API-008":
            targets = alert["target_usernames"]
            if (type(alert["minimum_targets"]) is not int
                    or not 2 <= alert["minimum_targets"] <= 5
                    or not isinstance(targets, list)
                    or any(not isinstance(value, str) or value not in VALID_USERNAMES for value in targets)
                    or len(targets) != len(set(targets))
                    or targets != sorted(targets)
                    or type(alert["distinct_target_count"]) is not int
                    or alert["distinct_target_count"] != len(targets)
                    or alert["distinct_target_count"] < alert["minimum_targets"]
                    or alert["count"] < alert["distinct_target_count"]):
                raise Priority2ContractError("API account-switching metadata is invalid")
        elif rule_id == "API-002":
            endpoints = alert["endpoint_classes"]
            allowed_endpoints = {
                "profile_read", "enrolment_read", "results_read", "finance_read",
                "account_update", "admin_role", "data_export", "unknown",
            }
            if (type(alert["minimum_endpoints"]) is not int
                    or not 2 <= alert["minimum_endpoints"] <= 8
                    or type(alert["distinct_endpoint_count"]) is not int
                    or alert["distinct_endpoint_count"] < alert["minimum_endpoints"]
                    or not isinstance(endpoints, list)
                    or any(not isinstance(value, str) or value not in allowed_endpoints for value in endpoints)
                    or len(endpoints) != len(set(endpoints))
                    or endpoints != sorted(endpoints)
                    or len(endpoints) != alert["distinct_endpoint_count"]
                    or alert["count"] < alert["distinct_endpoint_count"]):
                raise Priority2ContractError("API endpoint enumeration metadata is invalid")
    else:
        if type(alert["count"]) is not int or alert["count"] != 1:
            raise Priority2ContractError("Priority 2 event count must be exactly one")
        if type(alert["time_window_seconds"]) is not int or alert["time_window_seconds"] != 1:
            raise Priority2ContractError("Priority 2 event indicator window must be one second")
        if len(refs) != 1:
            raise Priority2ContractError("Priority 2 event indicator must reference exactly one event")
    try:
        datetime.strptime(alert["detection_timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        raise Priority2ContractError("Priority 2 alert timestamp is invalid") from None
    if not isinstance(alert["message"], str) or not alert["message"].strip():
        raise Priority2ContractError("Priority 2 alert message is invalid")
    if rule_id.startswith("DATA-"):
        if not isinstance(alert["operation_ref"], str) or not _REQUEST_REF.fullmatch(alert["operation_ref"]):
            raise Priority2ContractError("Priority 2 operation reference is invalid")
        if (not isinstance(alert["record_category"], str)
                or alert["record_category"] not in {"profile", "enrolment", "results", "finance", "identity"}):
            raise Priority2ContractError("Priority 2 record category is invalid")
    else:
        if not isinstance(alert["request_ref"], str) or not _REQUEST_REF.fullmatch(alert["request_ref"]):
            raise Priority2ContractError("Priority 2 request reference is invalid")
        endpoint_choices = (
            {"profile_read", "enrolment_read", "results_read", "finance_read",
             "account_update", "admin_role", "data_export", "unknown"}
            if rule_id.startswith("API-") else
            {"home", "login", "account", "enrolment", "results", "finance",
             "admin_console", "upload", "download", "unknown"}
        )
        if not isinstance(alert["endpoint_class"], str) or alert["endpoint_class"] not in endpoint_choices:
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
    elif rule_id == "WEB-010":
        if (not isinstance(alert["request_shape"], str)
                or alert["request_shape"] not in {"well_formed", "malformed"}
                or not isinstance(alert["response_class"], str)
                or alert["response_class"] not in {
            "success", "denied", "not_found", "client_error", "server_error",
            "unexpected", "empty", "unexpected_shape",
        } or not (
            alert["request_shape"] == "malformed"
            or alert["response_class"] in {"unexpected", "unexpected_shape"}
        )):
            raise Priority2ContractError("Malformed request classification is invalid")
    elif rule_id == "API-005":
        role_policy = {
            "student": {"profile_read", "enrolment_read", "results_read"},
            "staff": {"profile_read", "enrolment_read", "results_read", "finance_read"},
            "support": {"profile_read", "enrolment_read", "account_update"},
            "administrator": {
                "profile_read", "enrolment_read", "results_read", "finance_read",
                "account_update", "admin_role", "data_export",
            },
        }
        if (not isinstance(alert["actor_role"], str)
                or alert["actor_role"] not in role_policy
                or not isinstance(alert["target_username"], str)
                or alert["target_username"] not in VALID_USERNAMES
                or not isinstance(alert["authorization_decision"], str)
                or alert["authorization_decision"] not in {"allowed", "denied"}
                or type(alert["policy_version"]) is not int
                or alert["policy_version"] != 1
                or alert["endpoint_class"] in role_policy.get(alert["actor_role"], set())):
            raise Priority2ContractError("Synthetic API role-policy mismatch metadata is invalid")
    elif rule_id == "API-006":
        if (not isinstance(alert["parameter_profile"], str)
                or alert["parameter_profile"] not in {"unexpected", "malformed"}):
            raise Priority2ContractError("API parameter-profile anomaly metadata is invalid")
    elif rule_id == "API-007":
        if (not isinstance(alert["response_class"], str)
                or alert["response_class"] not in {"server_error", "unexpected", "unexpected_shape"}):
            raise Priority2ContractError("API response anomaly metadata is invalid")
    elif rule_id == "DATA-006":
        if (alert["authorization_decision"] != "denied"
                or not isinstance(alert["owner_username"], str)
                or alert["owner_username"] not in VALID_USERNAMES):
            raise Priority2ContractError("Denied data-modification metadata is invalid")
    elif rule_id == "DATA-008":
        if (alert["authorization_decision"] != "allowed"
                or alert["access_time_profile"] != "outside_baseline"
                or not isinstance(alert["owner_username"], str)
                or alert["owner_username"] not in VALID_USERNAMES
                or not isinstance(alert["time_baseline_ref"], str)
                or not _REQUEST_REF.fullmatch(alert["time_baseline_ref"])):
            raise Priority2ContractError("Unusual data-access timing metadata is invalid")
    elif rule_id == "DATA-009":
        if (alert["authorization_decision"] != "allowed"
                or not isinstance(alert["owner_username"], str)
                or alert["owner_username"] not in VALID_USERNAMES
                or alert["owner_username"] == alert["username"]):
            raise Priority2ContractError("Cross-account data-access metadata is invalid")
    elif rule_id == "API-010":
        if (alert["authentication_decision"] not in {"missing", "invalid"}
                or alert["authorization_decision"] != "allowed"):
            raise Priority2ContractError("API authentication-bypass indicator metadata is invalid")
    return dict(alert)
