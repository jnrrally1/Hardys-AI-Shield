"""Independent replay verifier for Priority 2 WEB-001 through WEB-009."""

import json
from typing import Any

from app.event_contract_v3 import normalize_v3_events
from app.priority2_rule_contract import (
    CONTRACT_VERSION, RULES, Priority2ContractError, validate_priority2_alert,
)

EVIDENCE_CONTRACT_VERSION = "priority2-evidence-v1"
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


class Priority2EvidenceError(ValueError):
    """Priority 2 evidence does not match independent replay."""


def _expected(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    expected = []
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if event["event_type"] != "web_request_observed":
            continue
        matches = []
        if "sqli" in event["pattern_codes"]:
            matches.append(("WEB-001", {"pattern_code": "sqli"}))
        if "xss" in event["pattern_codes"]:
            matches.append(("WEB-002", {"pattern_code": "xss"}))
        if "path_traversal" in event["pattern_codes"]:
            matches.append(("WEB-004", {"pattern_code": "path_traversal"}))
        if "file_inclusion" in event["pattern_codes"]:
            matches.append(("WEB-005", {"pattern_code": "file_inclusion"}))
        if "command_injection" in event["pattern_codes"]:
            matches.append(("WEB-006", {"pattern_code": "command_injection"}))
        if event["path_class"] in {"unusual", "nonexistent"}:
            matches.append(("WEB-007", {"path_class": event["path_class"]}))
        if event["path_class"] == "restricted" and event["endpoint_class"] in {
            "admin_console", "finance", "upload", "download",
        }:
            matches.append(("WEB-008", {"path_class": "restricted"}))
        method_policy = {
            "home": {"GET", "HEAD"}, "login": {"GET", "POST"},
            "account": {"GET", "POST", "PATCH"}, "enrolment": {"GET", "POST"},
            "results": {"GET"}, "finance": {"GET", "POST"},
            "admin_console": {"GET", "POST", "PATCH"},
            "upload": {"POST"}, "download": {"GET"},
        }
        if (event["endpoint_class"] in method_policy
                and event["http_method"] not in method_policy[event["endpoint_class"]]):
            matches.append(("WEB-009", {
                "http_method": event["http_method"], "method_policy_version": 1,
            }))
        if event["origin_class"] in {"cross_site", "missing"} and event["csrf_decision"] in {"failed", "missing"}:
            matches.append(("WEB-003", {
                "origin_class": event["origin_class"],
                "csrf_decision": event["csrf_decision"],
            }))
        for rule_id, extra in matches:
            spec = RULES[rule_id]
            expected.append({
                "rule_id": rule_id,
                "rule": spec["name"],
                "username": event["username"],
                "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"],
                "time_window_seconds": 1,
                "severity": spec["severity"],
                "message": _MESSAGES[rule_id],
                "request_ref": event["request_ref"],
                "endpoint_class": event["endpoint_class"],
                **extra,
            })
    return expected


def verify_priority2_batch1_alerts(events: Any, alerts: Any) -> dict[str, Any]:
    try:
        normalized = normalize_v3_events(events)
        if not isinstance(alerts, list):
            raise Priority2EvidenceError("Priority 2 alerts must be a list")
        supplied = []
        for alert in alerts:
            if not isinstance(alert, dict):
                raise Priority2EvidenceError("Priority 2 alert record is invalid")
            rule_id = alert.get("rule_id")
            validate_priority2_alert(rule_id, alert)
            supplied.append(json.dumps(alert, sort_keys=True, separators=(",", ":")))
        expected = _expected(normalized)
        expected_json = [json.dumps(item, sort_keys=True, separators=(",", ":")) for item in expected]
        if sorted(supplied) != sorted(expected_json):
            raise Priority2EvidenceError("Priority 2 evidence does not match independent replay")
        return {
            "contract_version": EVIDENCE_CONTRACT_VERSION,
            "rule_contract_version": CONTRACT_VERSION,
            "verified": True,
            "verified_alert_count": len(expected),
            "verified_alerts": expected,
            "limitations": [
                "Replay establishes consistency with supplied fictional v3 events only.",
                "Pattern codes are preclassified synthetic labels and do not prove exploitation or execution.",
            ],
        }
    except Priority2EvidenceError:
        raise
    except (ValueError, TypeError, KeyError):
        raise Priority2EvidenceError("Priority 2 evidence is invalid") from None
