"""Reviewer-facing descriptions and replay-backed alert explanations.

This module works only with fictional events. It does not persist data or infer
that a detected pattern is malicious.
"""

from copy import deepcopy
from typing import Any

from app import detections
from app.dashboard_data import verified_simulated_alerts
from app.log_parser import normalize_events
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1


RULE_CATALOGUE: dict[str, dict[str, Any]] = {
    "AUTH-001": {
        "name": "Repeated failed logins",
        "detects": "Repeated simulated sign-in failures for one fictional account.",
        "event_types": ("login_failed",),
        "threshold": 3,
        "window_seconds": 300,
        "severity": "medium",
        "grouping": "One fictional username across simulated sources; at most one alert per username for its strongest window.",
        "meaning": "The linked failures meet the detector's configured count and rolling-window condition.",
        "does_not_prove": "It does not establish malicious intent, a real account compromise, or actual UG/iEnabler activity.",
    },
    "AUTH-002": {
        "name": "Multiple accounts failing from one source",
        "detects": "Failed sign-ins from at least three distinct fictional accounts using one simulated source.",
        "event_types": ("login_failed",),
        "threshold": 3,
        "window_seconds": 300,
        "severity": "medium",
        "grouping": "One simulated source; repeated failures from one account do not increase the distinct-account threshold. One strongest window is reported per source, with ties selecting the earliest endpoint.",
        "meaning": "The linked failures include at least three distinct fictional usernames from the same source in the selected rolling window.",
        "does_not_prove": "It does not establish malicious intent, coordination, a real attack source, or actual UG/iEnabler activity.",
    },
    "AUTH-003": {
        "name": "Successful login outside a simulated baseline",
        "detects": "A fictional successful login whose UTC hour or simulated source differs from the version 1 fictional baseline.",
        "event_types": ("login_success",),
        "threshold": None,
        "window_seconds": None,
        "severity": "low",
        "grouping": "One alert per deviating successful-login event; time ranges include their start and exclude their end, including overnight ranges.",
        "meaning": "The event differs from the supplied fictional baseline in one or both reported dimensions.",
        "does_not_prove": "An unusual event is not proof of malicious activity. The schema-v2 metadata is not authenticated; replay checks it against the current in-code baseline, but does not prove who authorized or supplied that baseline.",
    },
    "ACCOUNT-001": {
        "name": "Repeated MFA failures",
        "detects": "At least three simulated MFA failures for one fictional account within 600 seconds.",
        "event_types": ("mfa_failed",),
        "threshold": 3,
        "window_seconds": 600,
        "severity": "medium",
        "grouping": "By fictional username across simulated sources; one strongest qualifying window per username, with ties selecting the earliest endpoint.",
        "meaning": "The linked MFA failure events meet the threshold in the inclusive rolling window.",
        "does_not_prove": "It does not establish account compromise, malicious intent, or actual UG/iEnabler activity.",
    },
    "ACCOUNT-002": {
        "name": "Repeated password-reset requests",
        "detects": "At least three simulated password-reset requests for one fictional account within 3,600 seconds.",
        "event_types": ("password_reset_requested",),
        "threshold": 3,
        "window_seconds": 3600,
        "severity": "low",
        "grouping": "By fictional username across simulated sources; one strongest qualifying window per username, with ties selecting the earliest endpoint.",
        "meaning": "The linked reset-request events meet the threshold in the inclusive rolling window.",
        "does_not_prove": "It does not establish a password change, account compromise, malicious intent, or actual UG/iEnabler activity.",
    },
    "ACCOUNT-003": {
        "name": "Account lock after authentication failures",
        "detects": "A fictional account_locked event with at least three preceding login_failed and/or mfa_failed events in the prior 300 seconds.",
        "event_types": ("login_failed", "mfa_failed", "account_locked"),
        "threshold": 3,
        "window_seconds": 300,
        "severity": "medium",
        "grouping": "By fictional username across simulated sources; one alert per qualifying lock event. The lower boundary is inclusive and the lock timestamp is exclusive for failures.",
        "meaning": "The linked failures are strictly earlier than, and within the configured window before, the linked lock event.",
        "does_not_prove": "Temporal ordering and account association do not prove that the failures caused the lock or that any real account was affected.",
    },
}

_DETECTORS = {
    "AUTH-001": detections.detect_repeated_failed_logins,
    "AUTH-002": detections.detect_multiple_account_failures,
    "AUTH-003": detections.detect_unusual_logins,
    "ACCOUNT-001": detections.detect_repeated_mfa_failures,
    "ACCOUNT-002": detections.detect_repeated_password_reset_requests,
    "ACCOUNT-003": detections.detect_account_lock_after_auth_failures,
}


def _replay(rule_id: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    detector = _DETECTORS[rule_id]
    if rule_id == "AUTH-003":
        return detector(events, deepcopy(FICTIONAL_LOGIN_BASELINES_V1))
    return detector(events)


def _matches_replayed_alert(alert: dict[str, Any], replayed: dict[str, Any]) -> bool:
    common_fields = ("rule_id", "username", "severity", "detection_timestamp")
    if any(alert.get(field) != replayed.get(field) for field in common_fields):
        return False
    if alert.get("related_event_ids") != replayed.get("related_event_ids"):
        return False
    rule_id = alert["rule_id"]
    if rule_id == "AUTH-001":
        return len(alert["related_event_ids"]) == replayed.get("count")
    if rule_id == "AUTH-002":
        return alert.get("distinct_account_count") == replayed.get("distinct_account_count")
    if rule_id == "AUTH-003":
        return (all(alert.get(field) == replayed.get(field) for field in (
            "observed_source_id", "baseline_version", "deviation_codes", "count",
        )) and alert.get("account", alert.get("username")) == replayed.get("account"))
    if rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
        return all(alert.get(field) == replayed.get(field) for field in (
            "count", "threshold", "time_window_seconds",
        ))
    return all(alert.get(field) == replayed.get(field) for field in (
        "count", "minimum_failures", "failure_count", "lock_event_id", "time_window_seconds",
    ))


def _semantic_signature(alert: dict[str, Any], events_by_id: dict[str, dict[str, Any]]) -> tuple[Any, ...]:
    """Identity of a validated alert that intentionally excludes alert_id."""
    rule_id = alert["rule_id"]
    # Event-list order is presentation detail for duplicate grouping. The
    # rule-specific metadata below retains meaningful distinctions (including
    # ACCOUNT-003's explicit lock event ID).
    event_ids = tuple(sorted(alert["related_event_ids"]))
    common: tuple[Any, ...] = (
        rule_id, event_ids, alert["username"].strip().casefold(),
        alert["detection_timestamp"], alert["severity"],
    )
    if rule_id == "AUTH-001":
        metadata = (len(event_ids), alert.get("time_window_seconds"))
    elif rule_id == "AUTH-002":
        linked = [events_by_id[event_id] for event_id in event_ids]
        metadata = (
            len(event_ids), alert.get("distinct_account_count"),
            tuple(sorted({event["simulated_source_id"] for event in linked})),
            alert.get("time_window_seconds"),
        )
    elif rule_id == "AUTH-003":
        metadata = (
            alert.get("count"), alert.get("baseline_version"),
            alert.get("observed_source_id"), tuple(alert.get("deviation_codes", ())),
        )
    elif rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
        metadata = (alert.get("count"), alert.get("threshold"), alert.get("time_window_seconds"))
    else:
        metadata = (
            alert.get("count"), alert.get("minimum_failures"), alert.get("failure_count"),
            alert.get("lock_event_id"), alert.get("time_window_seconds"),
        )
    return (*common, metadata)


def _qualification(alert: dict[str, Any], related: list[dict[str, Any]]) -> str:
    rule_id = alert["rule_id"]
    username = alert["username"]
    if rule_id == "AUTH-001":
        return (f"The replay found {len(related)} linked login_failed events for {username}; "
                "the alert is the strongest window meeting the default threshold of 3 within 300 seconds.")
    if rule_id == "AUTH-002":
        source = related[0]["simulated_source_id"]
        return (f"The replay found {alert['distinct_account_count']} distinct fictional usernames and "
                f"{len(related)} failed-login records from {source} in the selected 300-second window.")
    if rule_id == "AUTH-003":
        codes = ", ".join(alert["deviation_codes"])
        return (f"The linked successful login was flagged by the current version {alert['baseline_version']} "
                f"fictional-baseline replay for: {codes}. This is a replay result, not authenticated provenance.")
    if rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
        return (f"The replay found {alert['count']} linked {related[0]['event_type']} events for {username}; "
                f"the configured threshold is {alert['threshold']} within {alert['time_window_seconds']} seconds.")
    failures = [event for event in related if event["event_type"] != "account_locked"]
    lock = next(event for event in related if event["event_type"] == "account_locked")
    return (f"The replay linked {len(failures)} earlier authentication failures to lock event "
            f"{lock['event_id']}; the minimum is {alert['minimum_failures']} within "
            f"{alert['time_window_seconds']} seconds. The ordering does not establish causation.")


def build_alert_explanation(
    alert: Any,
    events: Any,
    *,
    original_batch_events: Any = None,
    presented_alerts: Any = None,
) -> dict[str, Any]:
    """Explain one selected alert, requiring its exact original event batch.

    ``events`` is the complete stored event collection used for relationship
    validation. ``original_batch_events`` must come from a trusted in-session
    record of the batch passed to detection; it is never inferred from stored
    event attributes. If ``presented_alerts`` is supplied, semantic duplicates
    are withheld as a group.
    """
    if not isinstance(alert, dict):
        return {"available": False, "status": "invalid", "reason": "The alert record is invalid."}
    if presented_alerts is None:
        selected_alerts = [dict(alert)]
        selected_index = 0
    elif isinstance(presented_alerts, (list, tuple)):
        selected_alerts = list(presented_alerts)
        selected_index = next(
            (index for index, candidate in enumerate(selected_alerts) if candidate is alert),
            next((index for index, candidate in enumerate(selected_alerts)
                  if isinstance(candidate, dict) and candidate.get("alert_id") == alert.get("alert_id")), -1),
        )
        if selected_index < 0:
            return {"available": False, "status": "invalid", "reason": "The selected alert is not in the presented set."}
        selected_alerts[selected_index] = dict(alert)
    else:
        return {"available": False, "status": "invalid", "reason": "The presented alert set is invalid."}
    batches = {}
    context_id = alert.get("alert_id")
    if not isinstance(context_id, str):
        context_id = f"__selected_alert_context_{selected_index}__"
        selected_alerts[selected_index]["alert_id"] = context_id
    if original_batch_events is not None:
        batches[context_id] = original_batch_events
    return build_alert_explanations(selected_alerts, events, batches)[selected_index]


def build_alert_explanations(
    alerts: Any,
    stored_events: Any,
    original_batches: Any = None,
) -> list[dict[str, Any]]:
    """Build explanations only for unique alerts with known original batches.

    ``original_batches`` maps persisted alert IDs to the exact event batch kept
    by the session that generated and saved those alerts. Database records alone
    do not establish batch membership, so absent entries are withheld.
    """
    if not isinstance(alerts, (list, tuple)) or not isinstance(stored_events, (list, tuple)):
        return [{"available": False, "status": "invalid", "reason": "Stored alert or event records are invalid."}
                for _ in alerts] if isinstance(alerts, (list, tuple)) else []
    if original_batches is None:
        original_batches = {}
    if not isinstance(original_batches, dict):
        original_batches = {}

    def unavailable(status: str, reason: str, alert: Any) -> dict[str, Any]:
        return {
            "alert_id": alert.get("alert_id") if isinstance(alert, dict) else None,
            "available": False, "status": status, "reason": reason,
        }

    if any(not isinstance(event, dict) for event in stored_events):
        return [unavailable("invalid", "The stored event collection is invalid.", alert) for alert in alerts]
    if any(not (
        event.get("simulated") is True
        or (type(event.get("simulated")) is int and event.get("simulated") == 1)
    ) for event in stored_events):
        return [unavailable("invalid", "Only explicitly simulated stored events can be explained.", alert)
                for alert in alerts]
    replay_input = [{**event, "simulated": True} for event in stored_events]
    try:
        normalized_stored_events = normalize_events(replay_input)
    except ValueError:
        return [unavailable("invalid", "The stored event collection failed contract validation.", alert)
                for alert in alerts]
    stored_by_id = {event["event_id"]: event for event in normalized_stored_events}

    normalized_alerts: list[dict[str, Any] | None] = []
    signatures: list[tuple[Any, ...] | None] = []
    for alert in alerts:
        if not isinstance(alert, dict) or alert.get("rule_id") not in RULE_CATALOGUE:
            normalized_alerts.append(None)
            signatures.append(None)
            continue
        validated, _ = verified_simulated_alerts([alert], list(stored_events))
        if len(validated) != 1:
            normalized_alerts.append(None)
            signatures.append(None)
            continue
        record = validated[0]
        try:
            signature = _semantic_signature(record, stored_by_id)
        except (KeyError, TypeError):
            signature = None
        normalized_alerts.append(record)
        signatures.append(signature)

    signature_counts: dict[tuple[Any, ...], int] = {}
    alert_id_counts: dict[str, int] = {}
    for alert, signature in zip(alerts, signatures):
        if signature is not None:
            signature_counts[signature] = signature_counts.get(signature, 0) + 1
        if isinstance(alert, dict) and isinstance(alert.get("alert_id"), str):
            alert_id_counts[alert["alert_id"]] = alert_id_counts.get(alert["alert_id"], 0) + 1

    results = []
    for alert, normalized_alert, signature in zip(alerts, normalized_alerts, signatures):
        if normalized_alert is None:
            results.append(unavailable("invalid", "Alert relationships or metadata could not be verified.", alert))
            continue
        alert_id = alert.get("alert_id")
        if signature is not None and signature_counts[signature] > 1:
            results.append(unavailable("duplicate", "A semantically identical alert is also present; neither copy is selected for explanation.", alert))
            continue
        if isinstance(alert_id, str) and alert_id_counts.get(alert_id, 0) > 1:
            results.append(unavailable("duplicate", "The alert identifier is duplicated in the presented set.", alert))
            continue
        if not isinstance(alert_id, str) or alert_id not in original_batches:
            results.append(unavailable("context_unavailable", "Original detection context is unavailable; stored schema-v2 records do not preserve event-batch membership.", alert))
            continue

        batch = original_batches[alert_id]
        if not isinstance(batch, (list, tuple)) or any(not isinstance(event, dict) for event in batch):
            results.append(unavailable("context_invalid", "The recorded original event batch is invalid.", alert))
            continue
        try:
            normalized_batch = normalize_events(batch)
        except ValueError:
            results.append(unavailable("context_invalid", "The recorded original event batch failed contract validation.", alert))
            continue
        batch_by_id = {event["event_id"]: event for event in normalized_batch}
        if (any(event_id not in batch_by_id for event_id in normalized_alert["related_event_ids"])
                or any(event_id not in stored_by_id or stored_by_id[event_id] != event
                       for event_id, event in batch_by_id.items())):
            results.append(unavailable("context_mismatch", "The recorded batch does not match the stored linked event records.", alert))
            continue

        rule_id = normalized_alert["rule_id"]
        matches = [
            candidate for candidate in _replay(rule_id, normalized_batch)
            if _matches_replayed_alert(normalized_alert, candidate)
        ]
        if len(matches) != 1:
            results.append(unavailable("replay_mismatch", "The alert does not match exactly one result from its recorded original batch.", alert))
            continue
        related = [batch_by_id[event_id] for event_id in normalized_alert["related_event_ids"]]
        catalogue = RULE_CATALOGUE[rule_id]
        results.append({
            "alert_id": alert_id,
            "available": True,
            "status": "verified",
            "rule_id": rule_id,
            "rule_name": catalogue["name"],
            "rule_explanation": catalogue["detects"],
            "event_types": catalogue["event_types"],
            "severity": catalogue["severity"],
            "qualification": _qualification(normalized_alert, related),
            "relationship": catalogue["grouping"],
            "interpretation_limit": catalogue["does_not_prove"],
            "related_events": related,
        })
    return results
