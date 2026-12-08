"""Isolated first-batch Priority 2 web request indicators."""

from datetime import datetime, timedelta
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



def detect_malformed_request_anomalies(events: Any) -> list[dict[str, Any]]:
    """WEB-010: one finding for malformed request metadata or unexpected response class."""
    batch = normalize_v3_events(events)
    return [
        _alert(
            "WEB-010", event,
            request_shape=event["request_shape"],
            response_class=event["response_class"],
        )
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "web_request_observed"
        and (
            event["request_shape"] == "malformed"
            or event["response_class"] in {"unexpected", "unexpected_shape"}
        )
    ]


def _best_api_window(
    events: list[dict[str, Any]], seconds: int, distinct_endpoints: bool = False,
) -> tuple[list[dict[str, Any]], datetime, int] | None:
    ordered = sorted(events, key=lambda item: (item["timestamp"], item["event_id"]))
    endpoints = sorted({
        datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
        for item in ordered
    })
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [
            item for item in ordered
            if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
        ]
        score = len({item["endpoint_class"] for item in members}) if distinct_endpoints else len(members)
        candidates.append((score, len(members), endpoint, members))
    if not candidates:
        return None
    score, _, endpoint, members = min(
        candidates,
        key=lambda item: (
            -item[0], -item[1], item[2],
            tuple(event["event_id"] for event in item[3]),
        ),
    )
    return members, endpoint, score


def _api_groups(events: list[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        if event["event_type"] == "api_request_observed":
            key = (event["username"], event["simulated_source_id"])
            grouped.setdefault(key, []).append(event)
    return grouped


def detect_excessive_api_requests(
    events: Any, minimum_requests: int = 20, time_window_seconds: int = 60,
) -> list[dict[str, Any]]:
    """API-001: excessive API request count per fictional account/source pair."""
    if type(minimum_requests) is not int or not 2 <= minimum_requests <= 10_000:
        raise ValueError("minimum_requests must be an integer from 2 through 10000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    alerts = []
    for (username, source), members in sorted(_api_groups(batch).items()):
        best = _best_api_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, _ = best
        if len(selected) < minimum_requests:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "API-001",
            "rule": RULES["API-001"]["name"],
            "username": username,
            "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["API-001"]["severity"],
            "message": _MESSAGES["API-001"],
            "request_ref": representative["request_ref"],
            "endpoint_class": representative["endpoint_class"],
            "simulated_source_id": source,
            "minimum_count": minimum_requests,
        })
    return alerts


def detect_api_endpoint_enumeration(
    events: Any, minimum_endpoints: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-002: distinct API endpoint-class fan-out per fictional account/source pair."""
    if type(minimum_endpoints) is not int or not 2 <= minimum_endpoints <= 8:
        raise ValueError("minimum_endpoints must be an integer from 2 through 8")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    alerts = []
    for (username, source), members in sorted(_api_groups(batch).items()):
        best = _best_api_window(members, time_window_seconds, distinct_endpoints=True)
        if best is None:
            continue
        selected, endpoint, distinct_count = best
        endpoint_classes = sorted({event["endpoint_class"] for event in selected})
        if distinct_count < minimum_endpoints:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "API-002",
            "rule": RULES["API-002"]["name"],
            "username": username,
            "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["API-002"]["severity"],
            "message": _MESSAGES["API-002"],
            "request_ref": representative["request_ref"],
            "endpoint_class": representative["endpoint_class"],
            "simulated_source_id": source,
            "distinct_endpoint_count": distinct_count,
            "endpoint_classes": endpoint_classes,
            "minimum_endpoints": minimum_endpoints,
        })
    return alerts



def detect_api_authorization_denial_burst(
    events: Any, minimum_denials: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-003: repeated denied authorization decisions per account/source pair."""
    if type(minimum_denials) is not int or not 2 <= minimum_denials <= 10_000:
        raise ValueError("minimum_denials must be an integer from 2 through 10000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    denied = [
        event for event in batch
        if event["event_type"] == "api_request_observed"
        and event["authorization_decision"] == "denied"
    ]
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in denied:
        grouped.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    alerts = []
    for (username, source), members in sorted(grouped.items()):
        best = _best_api_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, _ = best
        if len(selected) < minimum_denials:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "API-003",
            "rule": RULES["API-003"]["name"],
            "username": username,
            "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["API-003"]["severity"],
            "message": _MESSAGES["API-003"],
            "request_ref": representative["request_ref"],
            "endpoint_class": representative["endpoint_class"],
            "simulated_source_id": source,
            "minimum_count": minimum_denials,
        })
    return alerts


def _best_token_reference_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime, list[str], list[str]] | None:
    ordered = sorted(events, key=lambda item: (item["timestamp"], item["event_id"]))
    endpoints = sorted({
        datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
        for item in ordered
    })
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [
            item for item in ordered
            if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
        ]
        usernames = sorted({item["username"] for item in members})
        sources = sorted({item["simulated_source_id"] for item in members})
        candidates.append((len(usernames), len(sources), len(members), endpoint, members, usernames, sources))
    if not candidates:
        return None
    _, _, _, endpoint, members, usernames, sources = min(
        candidates,
        key=lambda item: (
            -item[0], -item[1], -item[2], item[3],
            tuple(event["event_id"] for event in item[4]),
        ),
    )
    return members, endpoint, usernames, sources


def detect_synthetic_token_reference_reuse(
    events: Any, minimum_distinct_usernames: int = 2,
    minimum_distinct_sources: int = 3, time_window_seconds: int = 3600,
) -> list[dict[str, Any]]:
    """API-004: synthetic token reference spans multiple actors or sources."""
    if type(minimum_distinct_usernames) is not int or not 2 <= minimum_distinct_usernames <= 5:
        raise ValueError("minimum_distinct_usernames must be an integer from 2 through 5")
    if type(minimum_distinct_sources) is not int or not 2 <= minimum_distinct_sources <= 3:
        raise ValueError("minimum_distinct_sources must be an integer from 2 through 3")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    by_token: dict[str, list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] == "api_request_observed":
            by_token.setdefault(event["token_ref"], []).append(event)
    alerts = []
    for token_ref, members in sorted(by_token.items()):
        best = _best_token_reference_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, usernames, sources = best
        if (len(usernames) < minimum_distinct_usernames
                and len(sources) < minimum_distinct_sources):
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "API-004",
            "rule": RULES["API-004"]["name"],
            "username": usernames[0],
            "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["API-004"]["severity"],
            "message": _MESSAGES["API-004"],
            "request_ref": representative["request_ref"],
            "endpoint_class": representative["endpoint_class"],
            "token_ref": token_ref,
            "distinct_username_count": len(usernames),
            "distinct_source_count": len(sources),
            "minimum_distinct_usernames": minimum_distinct_usernames,
            "minimum_distinct_sources": minimum_distinct_sources,
            "usernames": usernames,
            "simulated_source_ids": sources,
        })
    return alerts


_API_ROLE_POLICY_V1 = {
    "student": frozenset({"profile_read", "enrolment_read", "results_read"}),
    "staff": frozenset({"profile_read", "enrolment_read", "results_read", "finance_read"}),
    "support": frozenset({"profile_read", "enrolment_read", "account_update"}),
    "administrator": frozenset({
        "profile_read", "enrolment_read", "results_read", "finance_read",
        "account_update", "admin_role", "data_export",
    }),
}


def detect_api_role_privilege_violations(events: Any) -> list[dict[str, Any]]:
    """API-005: compare each request with the version-1 synthetic role policy."""
    batch = normalize_v3_events(events)
    return [
        _alert(
            "API-005", event,
            actor_role=event["actor_role"],
            target_username=event["target_username"],
            authorization_decision=event["authorization_decision"],
            policy_version=1,
        )
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "api_request_observed"
        and event["actor_role"] in _API_ROLE_POLICY_V1
        and event["endpoint_class"] not in _API_ROLE_POLICY_V1[event["actor_role"]]
    ]



def detect_api_parameter_manipulation_anomalies(events: Any) -> list[dict[str, Any]]:
    """API-006: flag unexpected or malformed synthetic parameter profiles."""
    batch = normalize_v3_events(events)
    return [
        _alert("API-006", event, parameter_profile=event["parameter_profile"])
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "api_request_observed"
        and event["parameter_profile"] in {"unexpected", "malformed"}
    ]


def detect_api_response_anomalies(events: Any) -> list[dict[str, Any]]:
    """API-007: flag server-error and unexpected response classifications."""
    batch = normalize_v3_events(events)
    return [
        _alert("API-007", event, response_class=event["response_class"])
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "api_request_observed"
        and event["response_class"] in {"server_error", "unexpected", "unexpected_shape"}
    ]


def _best_api_target_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime, list[str]] | None:
    ordered = sorted(events, key=lambda item: (item["timestamp"], item["event_id"]))
    endpoints = sorted({
        datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
        for item in ordered
    })
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [
            item for item in ordered
            if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
        ]
        targets = sorted({item["target_username"] for item in members})
        candidates.append((len(targets), len(members), endpoint, members, targets))
    if not candidates:
        return None
    _, _, endpoint, members, targets = min(
        candidates,
        key=lambda item: (
            -item[0], -item[1], item[2],
            tuple(event["event_id"] for event in item[3]),
        ),
    )
    return members, endpoint, targets


def detect_api_account_switching(
    events: Any, minimum_targets: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-008: one simulated source accesses multiple distinct target accounts."""
    if type(minimum_targets) is not int or not 2 <= minimum_targets <= 5:
        raise ValueError("minimum_targets must be an integer from 2 through 5")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] == "api_request_observed":
            by_source.setdefault(event["simulated_source_id"], []).append(event)
    alerts = []
    for source, members in sorted(by_source.items()):
        best = _best_api_target_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, targets = best
        if len(targets) < minimum_targets:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "API-008",
            "rule": RULES["API-008"]["name"],
            "username": representative["username"],
            "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["API-008"]["severity"],
            "message": _MESSAGES["API-008"],
            "request_ref": representative["request_ref"],
            "endpoint_class": representative["endpoint_class"],
            "simulated_source_id": source,
            "distinct_target_count": len(targets),
            "target_usernames": targets,
            "minimum_targets": minimum_targets,
        })
    return alerts



def detect_api_rate_limit_violations(
    events: Any, minimum_limited: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """API-009: repeated explicit rate-limit outcomes per account/source pair."""
    if type(minimum_limited) is not int or not 2 <= minimum_limited <= 10_000:
        raise ValueError("minimum_limited must be an integer from 2 through 10000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] == "api_request_observed" and event["rate_limit_decision"] == "limited":
            grouped.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    alerts = []
    for (username, source), members in sorted(grouped.items()):
        best = _best_api_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, _ = best
        if len(selected) < minimum_limited:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "API-009", "rule": RULES["API-009"]["name"],
            "username": username, "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["API-009"]["severity"], "message": _MESSAGES["API-009"],
            "request_ref": representative["request_ref"],
            "endpoint_class": representative["endpoint_class"],
            "simulated_source_id": source, "minimum_count": minimum_limited,
        })
    return alerts


def detect_api_authentication_bypass_indicators(events: Any) -> list[dict[str, Any]]:
    """API-010: authorization allowed despite missing/invalid authentication."""
    batch = normalize_v3_events(events)
    return [
        _alert(
            "API-010", event,
            authentication_decision=event["authentication_decision"],
            authorization_decision=event["authorization_decision"],
        )
        for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"]))
        if event["event_type"] == "api_request_observed"
        and event["authentication_decision"] in {"missing", "invalid"}
        and event["authorization_decision"] == "allowed"
    ]


def _best_data_read_window(
    events: list[dict[str, Any]], seconds: int,
) -> tuple[list[dict[str, Any]], datetime, int] | None:
    ordered = sorted(events, key=lambda item: (item["timestamp"], item["event_id"]))
    endpoints = sorted({
        datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
        for item in ordered
    })
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [
            item for item in ordered
            if start <= datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")) <= endpoint
        ]
        total = sum(item["record_count"] for item in members)
        candidates.append((total, len(members), endpoint, members))
    if not candidates:
        return None
    total, _, endpoint, members = min(
        candidates,
        key=lambda item: (
            -item[0], -item[1], item[2],
            tuple(event["event_id"] for event in item[3]),
        ),
    )
    return members, endpoint, total


def detect_excessive_data_record_access(
    events: Any, minimum_record_count: int = 1000,
    time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """DATA-001: aggregate allowed synthetic reads per account/source/category."""
    if type(minimum_record_count) is not int or not 1 <= minimum_record_count <= 1_000_000:
        raise ValueError("minimum_record_count must be an integer from 1 through 1000000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for event in batch:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "read"
                and event["authorization_decision"] == "allowed"):
            key = (event["username"], event["simulated_source_id"], event["record_category"])
            grouped.setdefault(key, []).append(event)
    alerts = []
    for (username, source, category), members in sorted(grouped.items()):
        best = _best_data_read_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, total = best
        if total < minimum_record_count:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "DATA-001", "rule": RULES["DATA-001"]["name"],
            "username": username, "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["DATA-001"]["severity"], "message": _MESSAGES["DATA-001"],
            "operation_ref": representative["operation_ref"],
            "record_category": category, "simulated_source_id": source,
            "record_count_total": total, "minimum_record_count": minimum_record_count,
        })
    return alerts



def detect_bulk_data_extraction(
    events: Any, minimum_record_count: int = 5000,
    time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """DATA-002: aggregate allowed read/download volume across data categories."""
    if type(minimum_record_count) is not int or not 1 <= minimum_record_count <= 1_000_000:
        raise ValueError("minimum_record_count must be an integer from 1 through 1000000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in batch:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] in {"read", "download"}
                and event["authorization_decision"] == "allowed"):
            grouped.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    alerts = []
    for (username, source), members in sorted(grouped.items()):
        best = _best_data_read_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, total = best
        if total < minimum_record_count:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "DATA-002", "rule": RULES["DATA-002"]["name"],
            "username": username, "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["DATA-002"]["severity"], "message": _MESSAGES["DATA-002"],
            "operation_ref": representative["operation_ref"],
            "record_category": representative["record_category"],
            "simulated_source_id": source,
            "record_count_total": total, "minimum_record_count": minimum_record_count,
        })
    return alerts


def detect_sensitive_data_access_anomalies(events: Any) -> list[dict[str, Any]]:
    """DATA-003: flag allowed access to synthetic sensitive finance/identity categories."""
    batch = normalize_v3_events(events)
    alerts = []
    for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_observed"
                and event["authorization_decision"] == "allowed"
                and event["sensitivity"] in {"sensitive", "restricted"}
                and event["record_category"] in {"finance", "identity"}):
            alerts.append({
                "rule_id": "DATA-003", "rule": RULES["DATA-003"]["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": RULES["DATA-003"]["severity"], "message": _MESSAGES["DATA-003"],
                "operation_ref": event["operation_ref"],
                "record_category": event["record_category"],
                "sensitivity": event["sensitivity"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
            })
    return alerts


def detect_unusual_download_activity(
    events: Any, minimum_downloads: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """DATA-004: repeated allowed downloads per fictional account/source/category."""
    if type(minimum_downloads) is not int or not 2 <= minimum_downloads <= 10_000:
        raise ValueError("minimum_downloads must be an integer from 2 through 10000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for event in batch:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "download"
                and event["authorization_decision"] == "allowed"):
            key = (event["username"], event["simulated_source_id"], event["record_category"])
            grouped.setdefault(key, []).append(event)
    alerts = []
    for (username, source, category), members in sorted(grouped.items()):
        best = _best_api_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, _ = best
        if len(selected) < minimum_downloads:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "DATA-004", "rule": RULES["DATA-004"]["name"],
            "username": username, "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["DATA-004"]["severity"], "message": _MESSAGES["DATA-004"],
            "operation_ref": representative["operation_ref"],
            "record_category": category, "simulated_source_id": source,
            "minimum_count": minimum_downloads,
        })
    return alerts


def detect_repeated_export_activity(
    events: Any, minimum_exports: int = 3, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """DATA-005: repeated allowed synthetic exports per fictional account/source."""
    if type(minimum_exports) is not int or not 2 <= minimum_exports <= 10_000:
        raise ValueError("minimum_exports must be an integer from 2 through 10000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in batch:
        if event["event_type"] == "data_export_observed" and event["authorization_decision"] == "allowed":
            grouped.setdefault((event["username"], event["simulated_source_id"]), []).append(event)
    alerts = []
    for (username, source), members in sorted(grouped.items()):
        best = _best_api_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, _ = best
        if len(selected) < minimum_exports:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "DATA-005", "rule": RULES["DATA-005"]["name"],
            "username": username, "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["DATA-005"]["severity"], "message": _MESSAGES["DATA-005"],
            "operation_ref": representative["operation_ref"],
            "record_category": representative["record_category"],
            "simulated_source_id": source, "minimum_count": minimum_exports,
        })
    return alerts


def detect_unauthorized_data_modification_attempts(events: Any) -> list[dict[str, Any]]:
    """DATA-006: flag denied synthetic update attempts, not successful modifications."""
    batch = normalize_v3_events(events)
    alerts = []
    for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "update"
                and event["authorization_decision"] == "denied"):
            alerts.append({
                "rule_id": "DATA-006", "rule": RULES["DATA-006"]["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": RULES["DATA-006"]["severity"], "message": _MESSAGES["DATA-006"],
                "operation_ref": event["operation_ref"],
                "record_category": event["record_category"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
            })
    return alerts


def detect_data_deletion_anomalies(
    events: Any, minimum_deletions: int = 5, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """DATA-007: repeated allowed synthetic deletes per account/source/category."""
    if type(minimum_deletions) is not int or not 2 <= minimum_deletions <= 10_000:
        raise ValueError("minimum_deletions must be an integer from 2 through 10000")
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 3600:
        raise ValueError("time_window_seconds must be an integer from 1 through 3600")
    batch = normalize_v3_events(events)
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for event in batch:
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "delete"
                and event["authorization_decision"] == "allowed"):
            grouped.setdefault(
                (event["username"], event["simulated_source_id"], event["record_category"]), []
            ).append(event)
    alerts = []
    for (username, source, category), members in sorted(grouped.items()):
        best = _best_api_window(members, time_window_seconds)
        if best is None:
            continue
        selected, endpoint, _ = best
        if len(selected) < minimum_deletions:
            continue
        representative = selected[-1]
        alerts.append({
            "rule_id": "DATA-007", "rule": RULES["DATA-007"]["name"],
            "username": username, "count": len(selected),
            "related_event_ids": [event["event_id"] for event in selected],
            "detection_timestamp": endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_window_seconds": time_window_seconds,
            "severity": RULES["DATA-007"]["severity"], "message": _MESSAGES["DATA-007"],
            "operation_ref": representative["operation_ref"],
            "record_category": category, "simulated_source_id": source,
            "minimum_count": minimum_deletions,
        })
    return alerts



def detect_unusual_data_access_timing(events: Any) -> list[dict[str, Any]]:
    """DATA-008: flag allowed synthetic reads/downloads explicitly outside a supplied baseline."""
    batch = normalize_v3_events(events)
    alerts = []
    for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_timing_observed"
                and event["operation_type"] in {"read", "download"}
                and event["authorization_decision"] == "allowed"
                and event["access_time_profile"] == "outside_baseline"):
            alerts.append({
                "rule_id": "DATA-008", "rule": RULES["DATA-008"]["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": RULES["DATA-008"]["severity"], "message": _MESSAGES["DATA-008"],
                "operation_ref": event["operation_ref"], "record_category": event["record_category"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
                "access_time_profile": event["access_time_profile"],
                "time_baseline_ref": event["time_baseline_ref"],
            })
    return alerts


def detect_cross_account_data_access(events: Any) -> list[dict[str, Any]]:
    """DATA-009: flag allowed synthetic reads where record owner differs from actor."""
    batch = normalize_v3_events(events)
    alerts = []
    for event in sorted(batch, key=lambda item: (item["timestamp"], item["event_id"])):
        if (event["event_type"] == "data_access_observed"
                and event["operation_type"] == "read"
                and event["authorization_decision"] == "allowed"
                and event["owner_username"] != event["username"]):
            alerts.append({
                "rule_id": "DATA-009", "rule": RULES["DATA-009"]["name"],
                "username": event["username"], "count": 1,
                "related_event_ids": [event["event_id"]],
                "detection_timestamp": event["timestamp"], "time_window_seconds": 1,
                "severity": RULES["DATA-009"]["severity"], "message": _MESSAGES["DATA-009"],
                "operation_ref": event["operation_ref"], "record_category": event["record_category"],
                "owner_username": event["owner_username"],
                "authorization_decision": event["authorization_decision"],
            })
    return alerts


def detect_data_access_export_sequences(
    events: Any, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """DATA-010: correlate allowed read access with a later allowed export on the same synthetic flow."""
    if type(time_window_seconds) is not int or not 1 <= time_window_seconds <= 600:
        raise ValueError("time_window_seconds must be an integer from 1 through 600")
    batch = normalize_v3_events(events)
    reads = [
        event for event in batch
        if event["event_type"] == "data_access_observed"
        and event["operation_type"] == "read"
        and event["authorization_decision"] == "allowed"
    ]
    exports = [
        event for event in batch
        if event["event_type"] == "data_export_observed"
        and event["authorization_decision"] == "allowed"
    ]
    alerts = []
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
                    and 0 <= (export_time - read_time).total_seconds() <= time_window_seconds):
                matches.append(read)
        if not matches:
            continue
        read = max(matches, key=lambda item: (item["timestamp"], item["event_id"]))
        elapsed = int((export_time - datetime.strptime(read["timestamp"], "%Y-%m-%dT%H:%M:%SZ")).total_seconds())
        alerts.append({
            "rule_id": "DATA-010", "rule": RULES["DATA-010"]["name"],
            "username": export["username"], "count": 2,
            "related_event_ids": [read["event_id"], export["event_id"]],
            "detection_timestamp": export["timestamp"],
            "time_window_seconds": max(1, elapsed),
            "severity": RULES["DATA-010"]["severity"], "message": _MESSAGES["DATA-010"],
            "operation_ref": export["operation_ref"], "record_category": export["record_category"],
            "simulated_source_id": export["simulated_source_id"],
            "data_flow_ref": export["data_flow_ref"], "export_ref": export["export_ref"],
        })
    return alerts
