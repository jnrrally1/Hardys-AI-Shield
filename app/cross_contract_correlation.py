"""Cross-contract correlation for strictly validated synthetic event batches.

The engine correlates v1 authentication, v2 completed role changes, and v3
sensitive data operations. v4 infrastructure/monitoring observations may be
attached as environment context only; they never establish user attribution.
No live telemetry, database, network, or automated response is used.
"""
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any

from app.log_parser import normalize_events
from app.event_contract_v2 import normalize_v2_events
from app.event_contract_v3 import normalize_v3_events
from app.event_contract_v4 import normalize_v4_events


SUPPORTED_CONTRACTS = frozenset({"v1", "v2", "v3", "v4"})
DEFAULT_CORRELATION_WINDOW_SECONDS = 900
DEFAULT_AUTH_FAILURE_WINDOW_SECONDS = 600


class CrossContractCorrelationError(ValueError):
    """Invalid contract batches or correlation parameters."""


def _time(event: dict[str, Any]) -> datetime:
    return datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


def _normalize_batches(events_by_contract: Any) -> dict[str, list[dict[str, Any]]]:
    if not isinstance(events_by_contract, dict):
        raise CrossContractCorrelationError("Contract batches must be an object")
    if not set(events_by_contract).issubset(SUPPORTED_CONTRACTS):
        raise CrossContractCorrelationError("Unsupported event contract family")
    normalized: dict[str, list[dict[str, Any]]] = {}
    for version in sorted(SUPPORTED_CONTRACTS):
        batch = events_by_contract.get(version, [])
        if not isinstance(batch, (list, tuple)):
            raise CrossContractCorrelationError("Each contract batch must be a list or tuple")
        if not batch:
            normalized[version] = []
            continue
        try:
            if version == "v1":
                normalized[version] = normalize_events(batch)
            elif version == "v2":
                normalized[version] = normalize_v2_events(batch)
            elif version == "v3":
                normalized[version] = normalize_v3_events(batch)
            else:
                normalized[version] = normalize_v4_events(batch)
        except ValueError:
            raise CrossContractCorrelationError(
                f"Event batch does not match contract {version}"
            ) from None
    all_ids = [
        event["event_id"]
        for batch in normalized.values()
        for event in batch
    ]
    if len(all_ids) != len(set(all_ids)):
        raise CrossContractCorrelationError("Event IDs must be unique across all contracts")
    if not all_ids:
        raise CrossContractCorrelationError("At least one synthetic event is required")
    return normalized


def _environment_context(
    events_v4: list[dict[str, Any]],
    source_id: str,
    start: datetime,
    end: datetime,
) -> list[str]:
    """Return time/source-matched infrastructure event IDs as context, not attribution."""
    context = []
    for event in events_v4:
        if event["simulated_source_id"] != source_id:
            continue
        observed = _time(event)
        if start - timedelta(seconds=60) <= observed <= end + timedelta(seconds=60):
            if event["event_type"] in {
                "service_health_observed",
                "service_availability_observed",
                "dependency_health_observed",
                "monitoring_alert_observed",
                "resource_pressure_observed",
                "request_outcome_observed",
            }:
                context.append(event["event_id"])
    return sorted(context)


def correlate_cross_contract_events(
    events_by_contract: Any,
    correlation_window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
    auth_failure_window_seconds: int = DEFAULT_AUTH_FAILURE_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Find a synthetic auth-pressure -> role-change -> sensitive-data chain.

    CORR-001 requires:
      1. At least three v1 login_failed events for one fictional actor/source.
      2. A later v1 login_success for that actor/source.
      3. A later v2 role_changed event initiated by that actor/source.
      4. A later allowed v3 sensitive/restricted data access or export owned by
         the role-change target, with the same actor/source.

    v4 infrastructure observations may be attached as environment context when
    source and time overlap. v4 has no user identity, so it is never treated as
    proof that the user caused the infrastructure observation.
    """
    if (type(correlation_window_seconds) is not int
            or not 1 <= correlation_window_seconds <= 3600
            or type(auth_failure_window_seconds) is not int
            or not 1 <= auth_failure_window_seconds <= 3600):
        raise CrossContractCorrelationError("Correlation windows must be integer seconds from 1 to 3600")

    batches = _normalize_batches(events_by_contract)
    failures: dict[tuple[str, str], list[dict[str, Any]]] = {}
    successes: dict[tuple[str, str], list[dict[str, Any]]] = {}
    password_resets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in batches["v1"]:
        key = (event["username"], event["simulated_source_id"])
        if event["event_type"] == "login_failed":
            failures.setdefault(key, []).append(event)
        elif event["event_type"] == "login_success":
            successes.setdefault(key, []).append(event)
        elif event["event_type"] == "password_reset_requested":
            password_resets.setdefault(key, []).append(event)

    role_changes: dict[tuple[str, str], list[dict[str, Any]]] = {}
    sessions: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in batches["v2"]:
        if event["event_type"] == "role_changed":
            key = (event["actor_username"], event["simulated_source_id"])
            role_changes.setdefault(key, []).append(event)
        elif event["event_type"] == "session_created":
            key = (event["username"], event["simulated_source_id"])
            sessions.setdefault(key, []).append(event)

    sensitive_operations: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    api_auth_inconsistencies: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in batches["v3"]:
        if (event["event_type"] == "api_request_observed"
                and event["authentication_decision"] in {"missing", "invalid"}
                and event["authorization_decision"] == "allowed"
                and event["response_class"] == "success"):
            key = (event["username"], event["simulated_source_id"])
            api_auth_inconsistencies.setdefault(key, []).append(event)
        elif event["event_type"] == "data_export_observed":
            if event["authorization_decision"] != "allowed":
                continue
            key = (event["username"], event["simulated_source_id"], event["owner_username"])
            sensitive_operations.setdefault(key, []).append(event)
        elif event["event_type"] == "data_access_observed":
            if (event["authorization_decision"] != "allowed"
                    or event["sensitivity"] not in {"sensitive", "restricted"}):
                continue
            key = (event["username"], event["simulated_source_id"], event["owner_username"])
            sensitive_operations.setdefault(key, []).append(event)

    # Build one incident per underlying sequence. Later successful logins or
    # sessions that belong to the same initiating failure/reset episode are
    # accumulated as evidence instead of producing duplicate incident IDs.
    incidents: list[dict[str, Any]] = []
    corr1_groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    for actor_source, actor_failures in sorted(failures.items()):
        actor, source_id = actor_source
        ordered_failures = sorted(actor_failures, key=lambda e: (e["timestamp"], e["event_id"]))
        actor_successes = sorted(
            successes.get(actor_source, []),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        actor_role_changes = sorted(
            role_changes.get(actor_source, []),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        for success in actor_successes:
            success_time = _time(success)
            prior_failures = [
                event for event in ordered_failures
                if timedelta(0) < success_time - _time(event)
                <= timedelta(seconds=auth_failure_window_seconds)
            ]
            if len(prior_failures) < 3:
                continue
            selected_failures = prior_failures[-3:]
            failure_ids = tuple(event["event_id"] for event in selected_failures)
            first_time = _time(selected_failures[0])
            if success_time - first_time > timedelta(seconds=correlation_window_seconds):
                continue
            for role_change in actor_role_changes:
                role_time = _time(role_change)
                if not success_time < role_time <= success_time + timedelta(seconds=correlation_window_seconds):
                    continue
                target = role_change["target_username"]
                operations = sensitive_operations.get((actor, source_id, target), [])
                for operation in sorted(operations, key=lambda e: (e["timestamp"], e["event_id"])):
                    operation_time = _time(operation)
                    if not role_time < operation_time <= first_time + timedelta(seconds=correlation_window_seconds):
                        continue
                    group_key = (
                        actor, target, source_id, failure_ids,
                        role_change["event_id"], operation["event_id"],
                    )
                    group = corr1_groups.setdefault(group_key, {
                        "actor": actor, "target": target, "source_id": source_id,
                        "failures": selected_failures, "successes": {},
                        "role_change": role_change, "operation": operation,
                        "first_time": first_time,
                    })
                    group["successes"][success["event_id"]] = success
                    # The earliest qualifying role/data pair is sufficient for
                    # this successful-login chain; continue to collect other
                    # successful logins for the same pair.
                    break

    for group in corr1_groups.values():
        actor = group["actor"]
        target = group["target"]
        source_id = group["source_id"]
        selected_failures = group["failures"]
        success_events = sorted(
            group["successes"].values(),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        role_change = group["role_change"]
        operation = group["operation"]
        first_time = group["first_time"]
        chain_events = selected_failures + success_events + [role_change, operation]
        chain_ids = [event["event_id"] for event in chain_events]
        context_ids = _environment_context(
            batches["v4"], source_id, first_time, _time(operation)
        )
        incident_material = "|".join([
            "CORR-001", actor, target, source_id,
            *[event["event_id"] for event in selected_failures],
            role_change["event_id"], operation["event_id"],
        ])
        incident_id = "SIMINC-" + sha256(incident_material.encode("utf-8")).hexdigest()[:20]
        incidents.append({
            "incident_id": incident_id,
            "correlation_rule_id": "CORR-001",
            "incident_type": "authentication_privilege_sensitive_data_chain",
            "status": "advisory_review",
            "actor_username": actor,
            "target_username": target,
            "simulated_source_id": source_id,
            "first_observed_at": selected_failures[0]["timestamp"],
            "last_observed_at": operation["timestamp"],
            "contributing_contracts": ["v1", "v2", "v3"],
            "contributing_event_ids": chain_ids,
            "environment_context_event_ids": context_ids,
            "stage_summary": [
                "three_or_more_failed_logins",
                "subsequent_successful_login",
                "completed_role_change",
                "allowed_sensitive_data_operation",
            ],
            "interpretation": (
                "A synthetic multi-contract sequence warrants review; "
                "correlation does not prove compromise, causation, or data exfiltration."
            ),
        })

    # CORR-002: group multiple qualifying sessions following the same reset
    # episode and preceding the same API inconsistency into one incident.
    corr2_groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    for actor_source, reset_events in sorted(password_resets.items()):
        actor, source_id = actor_source
        ordered_resets = sorted(reset_events, key=lambda e: (e["timestamp"], e["event_id"]))
        actor_sessions = sorted(
            sessions.get(actor_source, []),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        api_events = sorted(
            api_auth_inconsistencies.get(actor_source, []),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        for session in actor_sessions:
            session_time = _time(session)
            prior_resets = [
                event for event in ordered_resets
                if timedelta(0) < session_time - _time(event)
                <= timedelta(seconds=auth_failure_window_seconds)
            ]
            if len(prior_resets) < 2:
                continue
            selected_resets = prior_resets[-2:]
            reset_ids = tuple(event["event_id"] for event in selected_resets)
            first_time = _time(selected_resets[0])
            if session_time - first_time > timedelta(seconds=correlation_window_seconds):
                continue
            for api_event in api_events:
                api_time = _time(api_event)
                if not session_time < api_time <= first_time + timedelta(seconds=correlation_window_seconds):
                    continue
                group_key = (actor, source_id, reset_ids, api_event["event_id"])
                group = corr2_groups.setdefault(group_key, {
                    "actor": actor, "source_id": source_id,
                    "resets": selected_resets, "sessions": {},
                    "api_event": api_event, "first_time": first_time,
                })
                group["sessions"][session["event_id"]] = session

    for group in corr2_groups.values():
        actor = group["actor"]
        source_id = group["source_id"]
        selected_resets = group["resets"]
        session_events = sorted(
            group["sessions"].values(),
            key=lambda e: (e["timestamp"], e["event_id"]),
        )
        api_event = group["api_event"]
        first_time = group["first_time"]
        chain_events = selected_resets + session_events + [api_event]
        chain_ids = [event["event_id"] for event in chain_events]
        context_ids = _environment_context(
            batches["v4"], source_id, first_time, _time(api_event)
        )
        incident_material = "|".join([
            "CORR-002", actor, source_id,
            *[event["event_id"] for event in selected_resets],
            api_event["event_id"],
        ])
        incident_id = "SIMINC-" + sha256(incident_material.encode("utf-8")).hexdigest()[:20]
        incidents.append({
            "incident_id": incident_id,
            "correlation_rule_id": "CORR-002",
            "incident_type": "account_recovery_to_api_auth_inconsistency",
            "status": "advisory_review",
            "actor_username": actor,
            "target_username": api_event["target_username"],
            "simulated_source_id": source_id,
            "first_observed_at": selected_resets[0]["timestamp"],
            "last_observed_at": api_event["timestamp"],
            "contributing_contracts": ["v1", "v2", "v3"],
            "contributing_event_ids": chain_ids,
            "environment_context_event_ids": context_ids,
            "stage_summary": [
                "repeated_password_reset_requests",
                "subsequent_session_creation",
                "missing_or_invalid_authentication_with_allowed_api_access",
            ],
            "interpretation": (
                "A synthetic account-recovery and API-authentication inconsistency "
                "sequence warrants review; correlation does not prove account takeover "
                "or successful unauthorized access."
            ),
        })

    unique = {incident["incident_id"]: incident for incident in incidents}
    return sorted(
        unique.values(),
        key=lambda incident: (
            incident["first_observed_at"],
            incident["actor_username"],
            incident["incident_id"],
        ),
    )
