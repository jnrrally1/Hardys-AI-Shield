"""Independent replay verifier for Priority 2 WEB-001 through WEB-010 and API-001 through API-005."""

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
    "API-003": "One fictional API account and simulated source received repeated denied API authorization decisions.",
    "API-004": "One synthetic token reference appeared across multiple fictional accounts or an unusual number of simulated sources; this does not establish token theft or ownership.",
    "API-005": "An API request fell outside the supplied versioned synthetic role-to-endpoint policy; the recorded authorization outcome is shown without inferring access.",
    "API-006": "An API request carried an unexpected or malformed synthetic parameter-profile classification; no parameter values are retained.",
    "API-007": "An API request produced a server-error or unexpected response classification.",
    "API-008": "One simulated source accessed multiple distinct fictional target accounts within the configured window.",
    "API-009": "A fictional API client received repeated explicit rate-limit decisions within the configured window.",
    "API-010": "An API request was authorized despite a missing or invalid authentication classification; this is an inconsistency indicator, not proof of bypass.",
    "DATA-001": "A fictional account read an unusually large synthetic record volume in one data category within the configured window.",
    "DATA-002": "A fictional account retrieved a large aggregate volume of synthetic records across data categories within the configured window.",
    "DATA-003": "A fictional account accessed a synthetic sensitive or restricted data category; this is a review indicator, not proof of misuse.",
    "DATA-004": "A fictional account performed repeated synthetic download operations within the configured window.",
    "DATA-005": "A fictional account performed repeated allowed synthetic export operations within the configured window.",
    "DATA-006": "A synthetic data modification was explicitly denied by the recorded authorization decision; this indicates an attempted unauthorized change, not a successful modification.",
    "DATA-007": "A fictional account performed repeated allowed synthetic delete operations within the configured window.",
    "DATA-008": "An allowed synthetic data read or download was explicitly classified outside its supplied fictional time baseline; this is a review indicator, not proof of misuse.",
    "DATA-009": "A fictional account accessed a synthetic record assigned to a different fictional account; this does not establish unauthorized disclosure.",
    "DATA-010": "A synthetic data access and allowed export shared a flow reference within the configured correlation window; this is not proof of exfiltration.",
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

    # API-003: replay denied authorization counts per fictional account/source pair.
    denied_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "api_request_observed" and event["authorization_decision"] == "denied":
            denied_groups.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    for (username, source), group in sorted(denied_groups.items()):
        ordered = sorted(group, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            candidates.append((len(selected), endpoint, selected))
        if candidates:
            count, endpoint, selected = min(
                candidates,
                key=lambda item: (-item[0], item[1], tuple(row["event_id"] for row in item[2])),
            )
            if count >= 5:
                representative = selected[-1]
                spec = RULES["API-003"]
                expected.append({
                    "rule_id": "API-003", "rule": spec["name"], "username": username,
                    "count": count, "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["API-003"],
                    "request_ref": representative["request_ref"],
                    "endpoint_class": representative["endpoint_class"],
                    "simulated_source_id": source, "minimum_count": 5,
                })

    # API-004: group only by synthetic token reference; replay distinct accounts/sources.
    token_groups: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "api_request_observed":
            token_groups.setdefault(event["token_ref"], []).append(event)
    for token_ref, group in sorted(token_groups.items()):
        ordered = sorted(group, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=3600)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            usernames = sorted({item["username"] for item in selected})
            sources = sorted({item["simulated_source_id"] for item in selected})
            candidates.append((len(usernames), len(sources), len(selected), endpoint, selected, usernames, sources))
        if candidates:
            _, _, _, endpoint, selected, usernames, sources = min(
                candidates,
                key=lambda item: (
                    -item[0], -item[1], -item[2], item[3],
                    tuple(row["event_id"] for row in item[4]),
                ),
            )
            if len(usernames) >= 2 or len(sources) >= 3:
                representative = selected[-1]
                spec = RULES["API-004"]
                expected.append({
                    "rule_id": "API-004", "rule": spec["name"],
                    "username": usernames[0], "count": len(selected),
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 3600, "severity": spec["severity"],
                    "message": _MESSAGES["API-004"],
                    "request_ref": representative["request_ref"],
                    "endpoint_class": representative["endpoint_class"],
                    "token_ref": token_ref,
                    "distinct_username_count": len(usernames),
                    "distinct_source_count": len(sources),
                    "minimum_distinct_usernames": 2,
                    "minimum_distinct_sources": 3,
                    "usernames": usernames, "simulated_source_ids": sources,
                })

    # API-005: replay role/endpoint policy mismatches without importing detector code.
    role_policy = {
        "student": {"profile_read", "enrolment_read", "results_read"},
        "staff": {"profile_read", "enrolment_read", "results_read", "finance_read"},
        "support": {"profile_read", "enrolment_read", "account_update"},
        "administrator": {
            "profile_read", "enrolment_read", "results_read", "finance_read",
            "account_update", "admin_role", "data_export",
        },
    }
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "api_request_observed"
                and event["actor_role"] in role_policy
                and event["endpoint_class"] not in role_policy[event["actor_role"]]):
            spec = RULES["API-005"]
            expected.append({
                "rule_id": "API-005", "rule": spec["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["API-005"],
                "request_ref": event["request_ref"],
                "endpoint_class": event["endpoint_class"],
                "actor_role": event["actor_role"],
                "target_username": event["target_username"],
                "authorization_decision": event["authorization_decision"],
                "policy_version": 1,
            })
    # API-006 and API-007: event-level categorical indicators.
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if event["event_type"] != "api_request_observed":
            continue
        if event["parameter_profile"] in {"unexpected", "malformed"}:
            spec = RULES["API-006"]
            expected.append({
                "rule_id": "API-006", "rule": spec["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["API-006"],
                "request_ref": event["request_ref"],
                "endpoint_class": event["endpoint_class"],
                "parameter_profile": event["parameter_profile"],
            })
        if event["response_class"] in {"server_error", "unexpected", "unexpected_shape"}:
            spec = RULES["API-007"]
            expected.append({
                "rule_id": "API-007", "rule": spec["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["API-007"],
                "request_ref": event["request_ref"],
                "endpoint_class": event["endpoint_class"],
                "response_class": event["response_class"],
            })

    # API-008: independent replay of distinct target accounts per source.
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "api_request_observed":
            by_source.setdefault(event["simulated_source_id"], []).append(event)
    for source, members in sorted(by_source.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            targets = sorted({item["target_username"] for item in selected})
            candidates.append((len(targets), len(selected), endpoint, selected, targets))
        if candidates:
            _, _, endpoint, selected, targets = min(
                candidates,
                key=lambda item: (
                    -item[0], -item[1], item[2],
                    tuple(row["event_id"] for row in item[3]),
                ),
            )
            if len(targets) >= 3:
                representative = selected[-1]
                spec = RULES["API-008"]
                expected.append({
                    "rule_id": "API-008", "rule": spec["name"],
                    "username": representative["username"], "count": len(selected),
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["API-008"],
                    "request_ref": representative["request_ref"],
                    "endpoint_class": representative["endpoint_class"],
                    "simulated_source_id": source,
                    "distinct_target_count": len(targets),
                    "target_usernames": targets, "minimum_targets": 3,
                })
    # API-009: explicit limited outcomes grouped by fictional account and source.
    limited_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "api_request_observed" and event["rate_limit_decision"] == "limited":
            limited_groups.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    for (username, source), members in sorted(limited_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            candidates.append((len(selected), endpoint, selected))
        if candidates:
            count, endpoint, selected = min(
                candidates,
                key=lambda item: (-item[0], item[1], tuple(row["event_id"] for row in item[2])),
            )
            if count >= 5:
                representative = selected[-1]
                spec = RULES["API-009"]
                expected.append({
                    "rule_id": "API-009", "rule": spec["name"], "username": username,
                    "count": count, "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["API-009"],
                    "request_ref": representative["request_ref"],
                    "endpoint_class": representative["endpoint_class"],
                    "simulated_source_id": source, "minimum_count": 5,
                })

    # API-010: authorization must not be allowed when authentication is missing or invalid.
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "api_request_observed"
                and event["authentication_decision"] in {"missing", "invalid"}
                and event["authorization_decision"] == "allowed"):
            spec = RULES["API-010"]
            expected.append({
                "rule_id": "API-010", "rule": spec["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["API-010"],
                "request_ref": event["request_ref"],
                "endpoint_class": event["endpoint_class"],
                "authentication_decision": event["authentication_decision"],
                "authorization_decision": event["authorization_decision"],
            })

    # DATA-001: independent replay of record-count totals for allowed reads.
    data_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for event in events:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "read"
                and event["authorization_decision"] == "allowed"):
            data_groups.setdefault(
                (event["username"], event["simulated_source_id"], event["record_category"]), []
            ).append(event)
    for (username, source, category), members in sorted(data_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            total = sum(item["record_count"] for item in selected)
            candidates.append((total, len(selected), endpoint, selected))
        if candidates:
            total, _, endpoint, selected = min(
                candidates,
                key=lambda item: (
                    -item[0], -item[1], item[2],
                    tuple(row["event_id"] for row in item[3]),
                ),
            )
            if total >= 1000:
                representative = selected[-1]
                spec = RULES["DATA-001"]
                expected.append({
                    "rule_id": "DATA-001", "rule": spec["name"],
                    "username": username, "count": len(selected),
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["DATA-001"],
                    "operation_ref": representative["operation_ref"],
                    "record_category": category, "simulated_source_id": source,
                    "record_count_total": total, "minimum_record_count": 1000,
                })
    # DATA-002: aggregate allowed read/download volume across categories.
    bulk_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] in {"read", "download"}
                and event["authorization_decision"] == "allowed"):
            bulk_groups.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    for (username, source), members in sorted(bulk_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=600)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            total = sum(item["record_count"] for item in selected)
            candidates.append((total, len(selected), endpoint, selected))
        if candidates:
            total, _, endpoint, selected = min(
                candidates,
                key=lambda item: (
                    -item[0], -item[1], item[2],
                    tuple(row["event_id"] for row in item[3]),
                ),
            )
            if total >= 5000:
                representative = selected[-1]
                spec = RULES["DATA-002"]
                expected.append({
                    "rule_id": "DATA-002", "rule": spec["name"],
                    "username": username, "count": len(selected),
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 600, "severity": spec["severity"],
                    "message": _MESSAGES["DATA-002"],
                    "operation_ref": representative["operation_ref"],
                    "record_category": representative["record_category"],
                    "simulated_source_id": source,
                    "record_count_total": total, "minimum_record_count": 5000,
                })

    # DATA-003: allowed access to synthetic sensitive finance/identity categories.
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_observed"
                and event["authorization_decision"] == "allowed"
                and event["sensitivity"] in {"sensitive", "restricted"}
                and event["record_category"] in {"finance", "identity"}):
            spec = RULES["DATA-003"]
            expected.append({
                "rule_id": "DATA-003", "rule": spec["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["DATA-003"],
                "operation_ref": event["operation_ref"],
                "record_category": event["record_category"],
                "sensitivity": event["sensitivity"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
            })

    # DATA-004: repeated allowed downloads per account/source/category.
    download_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for event in events:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "download"
                and event["authorization_decision"] == "allowed"):
            download_groups.setdefault(
                (event["username"], event["simulated_source_id"], event["record_category"]), []
            ).append(event)
    for (username, source, category), members in sorted(download_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            selected = [
                item for item in ordered
                if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
            ]
            candidates.append((len(selected), endpoint, selected))
        if candidates:
            count, endpoint, selected = min(
                candidates,
                key=lambda item: (-item[0], item[1], tuple(row["event_id"] for row in item[2])),
            )
            if count >= 5:
                representative = selected[-1]
                spec = RULES["DATA-004"]
                expected.append({
                    "rule_id": "DATA-004", "rule": spec["name"],
                    "username": username, "count": count,
                    "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["DATA-004"],
                    "operation_ref": representative["operation_ref"],
                    "record_category": category, "simulated_source_id": source,
                    "minimum_count": 5,
                })

    # DATA-005: independent replay of repeated allowed export operations.
    export_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "data_export_observed" and event["authorization_decision"] == "allowed":
            export_groups.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    for (username, source), members in sorted(export_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=600)
            selected = [row for row in ordered if start <= datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")) <= endpoint]
            candidates.append((len(selected), endpoint, selected))
        if candidates:
            count, endpoint, selected = min(candidates, key=lambda item: (-item[0], item[1], tuple(row["event_id"] for row in item[2])))
            if count >= 3:
                representative = selected[-1]
                spec = RULES["DATA-005"]
                expected.append({
                    "rule_id": "DATA-005", "rule": spec["name"], "username": username,
                    "count": count, "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 600, "severity": spec["severity"],
                    "message": _MESSAGES["DATA-005"], "operation_ref": representative["operation_ref"],
                    "record_category": representative["record_category"], "simulated_source_id": source,
                    "minimum_count": 3,
                })

    # DATA-006: denied update attempts only; never characterize them as successful changes.
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_observed" and event["operation_type"] == "update"
                and event["authorization_decision"] == "denied"):
            spec = RULES["DATA-006"]
            expected.append({
                "rule_id": "DATA-006", "rule": spec["name"], "username": event["username"],
                "count": 1, "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["DATA-006"],
                "operation_ref": event["operation_ref"], "record_category": event["record_category"],
                "owner_username": event["owner_username"], "authorization_decision": "denied",
            })

    # DATA-007: repeated allowed deletes per fictional account/source/category.
    delete_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for event in events:
        if (event["event_type"] == "data_access_observed" and event["operation_type"] == "delete"
                and event["authorization_decision"] == "allowed"):
            delete_groups.setdefault((event["username"], event["simulated_source_id"], event["record_category"]), []).append(event)
    for (username, source, category), members in sorted(delete_groups.items()):
        ordered = sorted(members, key=lambda item: (item["timestamp"], item["event_id"]))
        candidates = []
        for endpoint_event in ordered:
            endpoint = datetime.fromisoformat(endpoint_event["timestamp"].replace("Z", "+00:00"))
            start = endpoint - timedelta(seconds=300)
            selected = [row for row in ordered if start <= datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")) <= endpoint]
            candidates.append((len(selected), endpoint, selected))
        if candidates:
            count, endpoint, selected = min(candidates, key=lambda item: (-item[0], item[1], tuple(row["event_id"] for row in item[2])))
            if count >= 5:
                representative = selected[-1]
                spec = RULES["DATA-007"]
                expected.append({
                    "rule_id": "DATA-007", "rule": spec["name"], "username": username,
                    "count": count, "related_event_ids": [row["event_id"] for row in selected],
                    "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "time_window_seconds": 300, "severity": spec["severity"],
                    "message": _MESSAGES["DATA-007"], "operation_ref": representative["operation_ref"],
                    "record_category": category, "simulated_source_id": source, "minimum_count": 5,
                })

    # DATA-008: replay only explicit outside-baseline timing classifications.
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_timing_observed"
                and event["operation_type"] in {"read", "download"}
                and event["authorization_decision"] == "allowed"
                and event["access_time_profile"] == "outside_baseline"):
            spec = RULES["DATA-008"]
            expected.append({
                "rule_id": "DATA-008", "rule": spec["name"], "username": event["username"],
                "count": 1, "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["DATA-008"],
                "operation_ref": event["operation_ref"], "record_category": event["record_category"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
                "access_time_profile": event["access_time_profile"],
                "time_baseline_ref": event["time_baseline_ref"],
            })

    # DATA-009: allowed reads where fictional record owner differs from actor.
    for event in sorted(events, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "read"
                and event["authorization_decision"] == "allowed"
                and event["owner_username"] != event["username"]):
            spec = RULES["DATA-009"]
            expected.append({
                "rule_id": "DATA-009", "rule": spec["name"], "username": event["username"],
                "count": 1, "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": spec["severity"], "message": _MESSAGES["DATA-009"],
                "operation_ref": event["operation_ref"], "record_category": event["record_category"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
            })

    # DATA-010: independent read/export correlation by flow, actor, source, owner and category.
    reads = [event for event in events if event["event_type"] == "data_access_observed"
             and event["operation_type"] == "read" and event["authorization_decision"] == "allowed"]
    exports = [event for event in events if event["event_type"] == "data_export_observed"
               and event["authorization_decision"] == "allowed"]
    for export in sorted(exports, key=lambda item: (item["timestamp"], item["event_id"])):
        export_time = datetime.strptime(export["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
        matches = []
        for read in reads:
            read_time = datetime.strptime(read["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
            if (read["username"] == export["username"]
                    and read["simulated_source_id"] == export["simulated_source_id"]
                    and read["data_flow_ref"] == export["data_flow_ref"]
                    and read["record_category"] == export["record_category"]
                    and read["owner_username"] == export["owner_username"]
                    and 0 <= (export_time - read_time).total_seconds() <= 600):
                matches.append(read)
        if matches:
            read = max(matches, key=lambda item: (item["timestamp"], item["event_id"]))
            elapsed = int((export_time - datetime.strptime(read["timestamp"], "%Y-%m-%dT%H:%M:%SZ")).total_seconds())
            spec = RULES["DATA-010"]
            expected.append({
                "rule_id": "DATA-010", "rule": spec["name"], "username": export["username"],
                "count": 2, "related_event_ids": [read["event_id"], export["event_id"]],
                "detection_timestamp": export["timestamp"], "time_window_seconds": max(1, elapsed),
                "severity": spec["severity"], "message": _MESSAGES["DATA-010"],
                "operation_ref": export["operation_ref"], "record_category": export["record_category"],
                "simulated_source_id": export["simulated_source_id"],
                "data_flow_ref": export["data_flow_ref"], "export_ref": export["export_ref"],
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
