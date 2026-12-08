"""Independent replay verifier for Priority 2 WEB-001 through WEB-010 and API-001 through API-002."""

import json
from datetime import datetime, timedelta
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
    "WEB-010": "A synthetic web request had malformed request metadata or an unexpected response classification.",
    "API-001": "One fictional API account and simulated source produced an unusually high request count in a short window.",
    "API-002": "One fictional API account and simulated source accessed many distinct API endpoint classes in a short window.",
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
        if (event["request_shape"] == "malformed"
                or event["response_class"] in {"unexpected", "unexpected_shape"}):
            matches.append(("WEB-010", {
                "request_shape": event["request_shape"],
                "response_class": event["response_class"],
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

    api_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "api_request_observed":
            api_groups.setdefault(
                (event["username"], event["simulated_source_id"]), []
            ).append(event)

    for (username, source), members in sorted(api_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        # Independent replay for API-001: strongest inclusive 60-second request-count window.
        count_candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=60)
            window_events = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            count_candidates.append((len(window_events), endpoint, window_events))
        if count_candidates:
            count, endpoint, selected = min(
                count_candidates,
                key=lambda item: (-item[0], item[1], tuple(row["event_id"] for row in item[2])),
            )
            if count >= 20:
                representative = selected[-1]
                spec = RULES["API-001"]
                expected.append({
                    "rule_id": "API-001", "rule": spec["name"],
                    "username": username, "count": count,
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 60, "severity": spec["severity"],
                    "message": _MESSAGES["API-001"],
                    "request_ref": representative["request_ref"],
                    "endpoint_class": representative["endpoint_class"],
                    "simulated_source_id": source, "minimum_count": 20,
                })

        # Independent replay for API-002: strongest inclusive 300-second distinct-endpoint window.
        endpoint_candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            window_events = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            distinct = len({item["endpoint_class"] for item in window_events})
            endpoint_candidates.append((distinct, len(window_events), endpoint, window_events))
        if endpoint_candidates:
            distinct, _, endpoint, selected = min(
                endpoint_candidates,
                key=lambda item: (
                    -item[0], -item[1], item[2],
                    tuple(row["event_id"] for row in item[3]),
                ),
            )
            if distinct >= 5:
                representative = selected[-1]
                endpoint_classes = sorted({row["endpoint_class"] for row in selected})
                spec = RULES["API-002"]
                expected.append({
                    "rule_id": "API-002", "rule": spec["name"],
                    "username": username, "count": len(selected),
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["API-002"],
                    "request_ref": representative["request_ref"],
                    "endpoint_class": representative["endpoint_class"],
                    "simulated_source_id": source,
                    "distinct_endpoint_count": distinct,
                    "endpoint_classes": endpoint_classes, "minimum_endpoints": 5,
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
