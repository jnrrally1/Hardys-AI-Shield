"""Independent, offline replay verification for structured simulated detection evidence.

The verifier deliberately re-implements rule semantics instead of calling the
production detector functions. It validates the complete evidence set against
the complete supplied event batch and explicit decision configuration.
It does not authenticate the source of events, configuration, or evidence.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from app.log_parser import (
    VALID_SIMULATED_SOURCE_IDS,
    VALID_USERNAMES,
    normalize_events,
)

EVIDENCE_CONTRACT_VERSION = "1.0"
EVIDENCE_CANONICALIZATION_VERSION = "detection-evidence-json-v1"
EVIDENCE_DIGEST_DOMAIN = "ug-ienabler-ai-shield/detection-evidence-set"
DETECTOR_VERSION = "1.0.0"

RULES = {
    "AUTH-001": {"severity": "medium", "scope": "account", "parameters": {"threshold", "window_seconds"}, "observations": {"event_count"}, "explanation": "AUTH001_THRESHOLD_REACHED"},
    "AUTH-002": {"severity": "medium", "scope": "simulated_source", "parameters": {"minimum_distinct_accounts", "window_seconds"}, "observations": {"event_count", "distinct_account_count"}, "explanation": "AUTH002_DISTINCT_ACCOUNT_THRESHOLD_REACHED"},
    "AUTH-003": {"severity": "low", "scope": "account", "parameters": {"baseline_version"}, "observations": {"event_count", "observed_source_id", "deviation_codes"}, "explanation": "AUTH003_BASELINE_DEVIATION"},
    "ACCOUNT-001": {"severity": "medium", "scope": "account", "parameters": {"threshold", "window_seconds"}, "observations": {"event_count"}, "explanation": "ACCOUNT001_MFA_FAILURE_THRESHOLD_REACHED"},
    "ACCOUNT-002": {"severity": "low", "scope": "account", "parameters": {"threshold", "window_seconds"}, "observations": {"event_count"}, "explanation": "ACCOUNT002_RESET_REQUEST_THRESHOLD_REACHED"},
    "ACCOUNT-003": {"severity": "medium", "scope": "account", "parameters": {"minimum_failures", "window_seconds"}, "observations": {"event_count", "failure_count", "lock_event_id"}, "explanation": "ACCOUNT003_LOCK_AFTER_FAILURES_PATTERN"},
}
CONFIG_FIELDS = {
    "AUTH-001": {"threshold", "window_seconds"},
    "AUTH-002": {"minimum_distinct_accounts", "window_seconds"},
    "AUTH-003": {"baseline_version"},
    "ACCOUNT-001": {"threshold", "window_seconds"},
    "ACCOUNT-002": {"threshold", "window_seconds"},
    "ACCOUNT-003": {"minimum_failures", "window_seconds"},
}


class EvidenceVerificationError(ValueError):
    """Evidence or replay context is malformed or unsupported."""


def _instant(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _positive_int(value: Any, field: str, maximum: int | None = None) -> None:
    if type(value) is not int or value < 1 or (maximum is not None and value > maximum):
        raise EvidenceVerificationError(f"Invalid configuration field: {field}")


def _validate_configuration(configuration: Any) -> dict[str, dict[str, int]]:
    if not isinstance(configuration, dict) or set(configuration) != set(CONFIG_FIELDS):
        raise EvidenceVerificationError("Complete explicit detector configuration is required")
    result = {}
    for rule_id, fields in CONFIG_FIELDS.items():
        values = configuration[rule_id]
        if not isinstance(values, dict) or set(values) != fields:
            raise EvidenceVerificationError(f"Invalid configuration shape for {rule_id}")
        normalized = dict(values)
        for field, value in normalized.items():
            maximum = 100 if field in {"threshold", "minimum_failures"} and rule_id.startswith("ACCOUNT-") else None
            _positive_int(value, field, maximum)
            if rule_id.startswith("ACCOUNT-") and field in {"threshold", "minimum_failures"} and value < 2:
                raise EvidenceVerificationError("Account-rule threshold is below its registered minimum")
            if field == "window_seconds" and rule_id.startswith("ACCOUNT-") and value > 86400:
                raise EvidenceVerificationError("Account-rule window exceeds its registered maximum")
        if rule_id == "AUTH-002" and normalized["minimum_distinct_accounts"] < 3:
            raise EvidenceVerificationError("AUTH-002 minimum distinct accounts must be at least three")
        if rule_id == "AUTH-003" and normalized["baseline_version"] != 1:
            raise EvidenceVerificationError("AUTH-003 baseline version is unsupported")
        result[rule_id] = normalized
    return result


def _validate_baseline(baselines: Any, version: int) -> dict[str, tuple[list[tuple[int, int]], frozenset[str]]]:
    if version != 1 or not isinstance(baselines, dict) or set(baselines) != {"version", "accounts"}:
        raise EvidenceVerificationError("AUTH-003 baseline is missing or unsupported")
    if type(baselines["version"]) is not int or baselines["version"] != version:
        raise EvidenceVerificationError("AUTH-003 baseline version does not match evidence")
    accounts = baselines["accounts"]
    if not isinstance(accounts, dict) or set(accounts) != set(VALID_USERNAMES):
        raise EvidenceVerificationError("AUTH-003 baseline account set is invalid")
    result = {}
    for username in sorted(VALID_USERNAMES):
        account = accounts[username]
        if not isinstance(account, dict) or set(account) != {"permitted_utc_hour_ranges", "permitted_simulated_source_ids"}:
            raise EvidenceVerificationError("AUTH-003 baseline structure is invalid")
        ranges = account["permitted_utc_hour_ranges"]
        sources = account["permitted_simulated_source_ids"]
        if not isinstance(ranges, list) or not ranges:
            raise EvidenceVerificationError("AUTH-003 baseline hour ranges are invalid")
        if not isinstance(sources, list) or not sources or any(type(x) is not str or x not in VALID_SIMULATED_SOURCE_IDS for x in sources) or len(sources) != len(set(sources)):
            raise EvidenceVerificationError("AUTH-003 baseline sources are invalid")
        normalized_ranges = []
        occupied = set()
        for item in ranges:
            if not isinstance(item, dict) or set(item) != {"start_hour", "end_hour"}:
                raise EvidenceVerificationError("AUTH-003 baseline range is invalid")
            start, end = item["start_hour"], item["end_hour"]
            if type(start) is not int or type(end) is not int or not 0 <= start <= 23 or not 0 <= end <= 24 or start == end:
                raise EvidenceVerificationError("AUTH-003 baseline range bounds are invalid")
            hours = set(range(start, end)) if start < end else set(range(start, 24)) | set(range(0, end))
            if occupied.intersection(hours):
                raise EvidenceVerificationError("AUTH-003 baseline ranges overlap")
            occupied.update(hours)
            normalized_ranges.append((start, end))
        result[username] = (normalized_ranges, frozenset(sources))
    return result


def canonical_evidence_bytes(records: Any) -> bytes:
    """Canonicalize a complete evidence set, excluding any detached digest."""
    if not isinstance(records, (list, tuple)):
        raise EvidenceVerificationError("Evidence records must be a list or tuple")
    try:
        payload = {
            "canonicalization_version": EVIDENCE_CANONICALIZATION_VERSION,
            "domain": EVIDENCE_DIGEST_DOMAIN,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "records": list(records),
        }
        return json.dumps(payload, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError):
        raise EvidenceVerificationError("Evidence cannot be canonically serialized") from None


def calculate_evidence_digest(records: Any) -> str:
    return hashlib.sha256(canonical_evidence_bytes(records)).hexdigest()


def _event_order(events: list[dict[str, Any]], event_ids: list[str]) -> list[str]:
    lookup = {event["event_id"]: event for event in events}
    return sorted(event_ids, key=lambda event_id: (lookup[event_id]["timestamp"], event_id))


def _envelope(rule_id: str, scope_id: str, event_ids: list[str], detected_at: str, parameters: dict[str, int], observations: dict[str, Any]) -> dict[str, Any]:
    rule = RULES[rule_id]
    return {
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "rule_id": rule_id,
        "detector_version": DETECTOR_VERSION,
        "decision": "alert",
        "severity": rule["severity"],
        "detected_at": detected_at,
        "scope": {"type": rule["scope"], "id": scope_id},
        "event_refs": event_ids,
        "parameters": parameters,
        "observations": observations,
        "explanation_code": rule["explanation"],
        "display_message": f"{rule_id} pattern detected in fictional simulated events",
    }


def _window_candidates(items: list[dict[str, Any]], seconds: int) -> list[tuple[datetime, list[dict[str, Any]]]]:
    ordered = sorted(items, key=lambda e: (e["timestamp"], e["event_id"]))
    endpoints = sorted({_instant(item["timestamp"]) for item in ordered})
    candidates = []
    for endpoint in endpoints:
        start = endpoint - timedelta(seconds=seconds)
        members = [item for item in ordered if start <= _instant(item["timestamp"]) <= endpoint]
        candidates.append((endpoint, members))
    return candidates


def _best_count_window(items: list[dict[str, Any]], seconds: int) -> tuple[datetime, list[dict[str, Any]]] | None:
    candidates = _window_candidates(items, seconds)
    if not candidates:
        return None
    # Highest count wins; ties choose the earliest endpoint.
    return min(candidates, key=lambda pair: (-len(pair[1]), pair[0]))


def _reference_replay(events: list[dict[str, Any]], config: dict[str, dict[str, int]], baselines: Any) -> list[dict[str, Any]]:
    """Independent reference implementation of all six documented rule semantics."""
    output = []
    by_user_type: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in events:
        by_user_type.setdefault((event["username"], event["event_type"]), []).append(event)

    # AUTH-001: maximum rolling failed-login count per account.
    p = config["AUTH-001"]
    users = sorted({e["username"] for e in events if e["event_type"] == "login_failed"})
    for username in users:
        members = by_user_type[(username, "login_failed")]
        best = _best_count_window(members, p["window_seconds"])
        if best and len(best[1]) >= p["threshold"]:
            endpoint, chosen = best
            refs = _event_order(events, [e["event_id"] for e in chosen])
            output.append(_envelope("AUTH-001", username, refs, endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), p, {"event_count": len(refs)}))

    # AUTH-002: maximum distinct-account count per simulated source.
    p = config["AUTH-002"]
    sources = sorted({e["simulated_source_id"] for e in events if e["event_type"] == "login_failed"})
    for source in sources:
        source_events = [e for e in events if e["event_type"] == "login_failed" and e["simulated_source_id"] == source]
        candidates = _window_candidates(source_events, p["window_seconds"])
        if not candidates:
            continue
        endpoint, chosen = min(candidates, key=lambda pair: (-len({e["username"] for e in pair[1]}), pair[0]))
        distinct = len({e["username"] for e in chosen})
        if distinct >= p["minimum_distinct_accounts"]:
            refs = _event_order(events, [e["event_id"] for e in chosen])
            output.append(_envelope("AUTH-002", source, refs, endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), p, {"event_count": len(refs), "distinct_account_count": distinct}))

    # AUTH-003: compare each successful login with the exact supplied baseline.
    p = config["AUTH-003"]
    baseline = _validate_baseline(baselines, p["baseline_version"])
    for event in events:
        if event["event_type"] != "login_success":
            continue
        ranges, sources = baseline[event["username"]]
        hour = _instant(event["timestamp"]).hour
        allowed_hour = any(start <= hour < end if start < end else hour >= start or hour < end for start, end in ranges)
        deviations = []
        if not allowed_hour:
            deviations.append("outside_permitted_utc_hours")
        if event["simulated_source_id"] not in sources:
            deviations.append("unapproved_simulated_source_id")
        if deviations:
            output.append(_envelope("AUTH-003", event["username"], [event["event_id"]], event["timestamp"], p, {"event_count": 1, "observed_source_id": event["simulated_source_id"], "deviation_codes": deviations}))

    # ACCOUNT-001 and ACCOUNT-002: maximum rolling count per account.
    for rule_id, event_type in (("ACCOUNT-001", "mfa_failed"), ("ACCOUNT-002", "password_reset_requested")):
        p = config[rule_id]
        users = sorted({e["username"] for e in events if e["event_type"] == event_type})
        for username in users:
            best = _best_count_window(by_user_type[(username, event_type)], p["window_seconds"])
            if best and len(best[1]) >= p["threshold"]:
                endpoint, chosen = best
                refs = _event_order(events, [e["event_id"] for e in chosen])
                output.append(_envelope(rule_id, username, refs, endpoint.strftime("%Y-%m-%dT%H:%M:%SZ"), p, {"event_count": len(refs)}))

    # ACCOUNT-003: each lock with enough strictly earlier same-account failures.
    p = config["ACCOUNT-003"]
    failure_types = {"login_failed", "mfa_failed"}
    for lock in sorted((e for e in events if e["event_type"] == "account_locked"), key=lambda e: (e["timestamp"], e["event_id"])):
        lock_time = _instant(lock["timestamp"])
        start = lock_time - timedelta(seconds=p["window_seconds"])
        failures = [
            e for e in events
            if e["username"] == lock["username"] and e["event_type"] in failure_types
            and start <= _instant(e["timestamp"]) < lock_time
        ]
        failures.sort(key=lambda e: (e["timestamp"], e["event_id"]))
        if len(failures) >= p["minimum_failures"]:
            chosen = failures + [lock]
            refs = _event_order(events, [e["event_id"] for e in chosen])
            output.append(_envelope("ACCOUNT-003", lock["username"], refs, lock["timestamp"], p, {"event_count": len(refs), "failure_count": len(failures), "lock_event_id": lock["event_id"]}))

    return sorted(output, key=lambda r: (r["rule_id"], r["detected_at"], r["scope"]["id"], r["event_refs"]))


def _validate_record(record: Any, events: list[dict[str, Any]]) -> dict[str, Any]:
    fields = {"evidence_contract_version", "rule_id", "detector_version", "decision", "severity", "detected_at", "scope", "event_refs", "parameters", "observations", "explanation_code", "display_message"}
    if not isinstance(record, dict) or set(record) != fields:
        raise EvidenceVerificationError("Evidence envelope fields are invalid")
    rule_id = record["rule_id"]
    if rule_id not in RULES or record["evidence_contract_version"] != EVIDENCE_CONTRACT_VERSION:
        raise EvidenceVerificationError("Evidence contract or rule is unsupported")
    rule = RULES[rule_id]
    if record["detector_version"] != DETECTOR_VERSION or record["decision"] != "alert" or record["severity"] != rule["severity"] or record["explanation_code"] != rule["explanation"]:
        raise EvidenceVerificationError("Evidence rule metadata is unsupported or inconsistent")
    if not isinstance(record["detected_at"], str):
        raise EvidenceVerificationError("Evidence timestamp is invalid")
    try:
        _instant(record["detected_at"])
    except ValueError:
        raise EvidenceVerificationError("Evidence timestamp is invalid") from None
    scope = record["scope"]
    if not isinstance(scope, dict) or set(scope) != {"type", "id"} or scope["type"] != rule["scope"]:
        raise EvidenceVerificationError("Evidence scope is invalid")
    allowed = VALID_USERNAMES if scope["type"] == "account" else VALID_SIMULATED_SOURCE_IDS
    if scope["id"] not in allowed:
        raise EvidenceVerificationError("Evidence scope identifier is invalid")
    refs = record["event_refs"]
    if not isinstance(refs, list) or not refs or any(type(x) is not str for x in refs) or len(refs) != len(set(refs)):
        raise EvidenceVerificationError("Evidence event references are invalid")
    lookup = {event["event_id"]: event for event in events}
    if any(ref not in lookup for ref in refs) or refs != _event_order(events, refs):
        raise EvidenceVerificationError("Evidence references are missing, out of batch, or not canonically ordered")
    if not isinstance(record["parameters"], dict) or set(record["parameters"]) != RULES[rule_id]["parameters"]:
        raise EvidenceVerificationError("Evidence parameters are invalid")
    if not isinstance(record["observations"], dict) or set(record["observations"]) != RULES[rule_id]["observations"]:
        raise EvidenceVerificationError("Evidence observations are invalid")
    if not isinstance(record["display_message"], str) or not record["display_message"] or len(record["display_message"]) > 500:
        raise EvidenceVerificationError("Evidence display message is invalid")
    return record


def build_detection_evidence(events: Any, configuration: Any, baselines: Any) -> list[dict[str, Any]]:
    """Adapt existing detector outputs into the strict Stage 6.2 v1 envelope.

    Configuration is mandatory and must be the exact values used for detection;
    no function defaults are inferred by this adapter.
    """
    from app.detections import (
        detect_account_lock_after_auth_failures,
        detect_multiple_account_failures,
        detect_repeated_failed_logins,
        detect_repeated_mfa_failures,
        detect_repeated_password_reset_requests,
        detect_unusual_logins,
    )

    validated = normalize_events(events)
    config = _validate_configuration(configuration)
    alerts = []
    for alert in detect_repeated_failed_logins(
        validated,
        threshold=config["AUTH-001"]["threshold"],
        time_window_seconds=config["AUTH-001"]["window_seconds"],
    ):
        alerts.append(("AUTH-001", alert))
    for alert in detect_multiple_account_failures(validated, minimum_accounts=config["AUTH-002"]["minimum_distinct_accounts"], time_window_seconds=config["AUTH-002"]["window_seconds"]):
        alerts.append(("AUTH-002", alert))
    for alert in detect_unusual_logins(validated, baselines):
        alerts.append(("AUTH-003", alert))
    for alert in detect_repeated_mfa_failures(
        validated,
        threshold=config["ACCOUNT-001"]["threshold"],
        time_window_seconds=config["ACCOUNT-001"]["window_seconds"],
    ):
        alerts.append(("ACCOUNT-001", alert))
    for alert in detect_repeated_password_reset_requests(
        validated,
        threshold=config["ACCOUNT-002"]["threshold"],
        time_window_seconds=config["ACCOUNT-002"]["window_seconds"],
    ):
        alerts.append(("ACCOUNT-002", alert))
    for alert in detect_account_lock_after_auth_failures(
        validated,
        minimum_failures=config["ACCOUNT-003"]["minimum_failures"],
        time_window_seconds=config["ACCOUNT-003"]["window_seconds"],
    ):
        alerts.append(("ACCOUNT-003", alert))

    records = []
    event_lookup = {event["event_id"]: event for event in validated}
    for rule_id, alert in alerts:
        refs = _event_order(validated, list(alert["related_event_ids"]))
        observations: dict[str, Any] = {"event_count": len(refs)}
        scope_id = alert["username"]
        parameters = config[rule_id]
        if rule_id == "AUTH-002":
            scope_id = event_lookup[refs[0]]["simulated_source_id"]
            observations["distinct_account_count"] = len({event_lookup[ref]["username"] for ref in refs})
        elif rule_id == "AUTH-003":
            observations.update({"observed_source_id": alert["observed_source_id"], "deviation_codes": list(alert["deviation_codes"])})
        elif rule_id == "ACCOUNT-003":
            observations.update({"failure_count": alert["failure_count"], "lock_event_id": alert["lock_event_id"]})
        records.append(_envelope(rule_id, scope_id, refs, alert["detection_timestamp"], parameters, observations))
    return sorted(records, key=lambda r: (r["rule_id"], r["detected_at"], r["scope"]["id"], r["event_refs"]))


def verify_detection_evidence_batch(events: Any, evidence_records: Any, configuration: Any, baselines: Any, trusted_expected_digest: str | None = None) -> dict[str, Any]:
    """Independently replay all six rules and compare the complete evidence set.

    A trusted expected digest is optional and must come from a separately
    protected source. A digest stored beside the evidence is not an anchor.
    """
    try:
        validated = normalize_events(events)
        config = _validate_configuration(configuration)
        if not isinstance(evidence_records, (list, tuple)):
            raise EvidenceVerificationError("Evidence records must be a list or tuple")
        supplied = [_validate_record(record, validated) for record in evidence_records]
        supplied = sorted(supplied, key=lambda r: (r["rule_id"], r["detected_at"], r["scope"]["id"], r["event_refs"]))
        expected = _reference_replay(validated, config, baselines)
        supplied_bytes = canonical_evidence_bytes(supplied)
        actual_digest = hashlib.sha256(supplied_bytes).hexdigest()
        if trusted_expected_digest is not None:
            if not isinstance(trusted_expected_digest, str) or len(trusted_expected_digest) != 64 or any(ch not in "0123456789abcdef" for ch in trusted_expected_digest):
                raise EvidenceVerificationError("Trusted expected digest is malformed")
            if actual_digest != trusted_expected_digest:
                return {"status": "invalid", "replay_status": "not_matched", "integrity_status": "digest_mismatch", "authenticity_status": "unavailable", "reason_codes": ["EVIDENCE_DIGEST_MISMATCH"], "expected_alert_count": len(expected), "supplied_alert_count": len(supplied), "evidence_digest": actual_digest}
            integrity = "digest_match_against_supplied_expected_value"
        else:
            integrity = "not_anchored"
        if canonical_evidence_bytes(supplied) != canonical_evidence_bytes(expected):
            return {"status": "invalid", "replay_status": "mismatch", "integrity_status": integrity, "authenticity_status": "unavailable", "reason_codes": ["INDEPENDENT_REPLAY_MISMATCH"], "expected_alert_count": len(expected), "supplied_alert_count": len(supplied), "evidence_digest": actual_digest}
        return {"status": "replay_matched_integrity_unanchored_authenticity_unavailable" if trusted_expected_digest is None else "replay_and_digest_matched_authenticity_unavailable", "replay_status": "matched", "integrity_status": integrity, "authenticity_status": "unavailable", "reason_codes": [], "expected_alert_count": len(expected), "supplied_alert_count": len(supplied), "evidence_digest": actual_digest}
    except EvidenceVerificationError as exc:
        return {"status": "unverifiable", "replay_status": "not_run", "integrity_status": "not_checked", "authenticity_status": "unavailable", "reason_codes": ["EVIDENCE_INPUT_INVALID"], "detail": str(exc)}
    except (TypeError, ValueError, KeyError, OverflowError):
        return {"status": "unverifiable", "replay_status": "not_run", "integrity_status": "not_checked", "authenticity_status": "unavailable", "reason_codes": ["VERIFICATION_CONTEXT_INVALID"]}
