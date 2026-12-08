"""Independent replay verifier for the six Priority 1 v2 detectors.

This module does not import or call app.additional_v2_detections.
It validates the complete synthetic v2 batch and independently replays each rule.
"""

import json
from datetime import datetime, timedelta
from typing import Any

from app.event_contract_v2 import normalize_v2_events, ROLES, PRIVILEGED_ACTIONS
from app.additional_v2_contract import (
    CONTRACT_VERSION, RULES, AdditionalV2ContractError,
    validate_v2_alert, validate_v2_configuration,
)

EVIDENCE_CONTRACT_VERSION = "additional-evidence-v2"\nRESTRICTED_RESOURCE_CLASSES = frozenset({"results", "finance", "admin_console"})


class AdditionalV2EvidenceError(ValueError):
    """A v2 additional-rule evidence set failed structural or replay validation."""


def _time(event: dict[str, Any]) -> datetime:
    return datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")


_MESSAGES = {
    "SESSION-001": "The number of concurrently active fictional sessions exceeded the configured account limit.",
    "SESSION-002": "Synthetic activity was recorded strictly after the referenced session expiry.",
    "SESSION-003": "Multiple fictional sessions were created and terminated within the configured window; this is a churn indicator, not proof of abuse.",
    "PRIV-001": "A fictional role-change attempt was explicitly denied; no successful privilege change is implied.",
    "PRIV-002": "An allowed resource access followed a recorded role change with the same synthetic change reference; causation and authorization are not established.",
    "PRIV-003": "A fictional privileged action was outside the supplied versioned role/action baseline.",
}


def _record(rule_id: str, username: str, refs: list[str], timestamp: str,
            window: int, **extra: Any) -> dict[str, Any]:
    spec = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "rule": spec["name"],
        "username": username,
        "related_event_ids": refs,
        "detection_timestamp": timestamp,
        "time_window_seconds": window,
        "severity": spec["severity"],
        "message": _MESSAGES[rule_id],
        **extra,
    }


def _baseline(value: Any) -> dict[str, frozenset[str]]:
    if not isinstance(value, dict) or set(value) != {"baseline_version", "allowed_actions"}:
        raise AdditionalV2EvidenceError("A complete synthetic baseline is required")
    if type(value["baseline_version"]) is not int or value["baseline_version"] != 1:
        raise AdditionalV2EvidenceError("Baseline version is invalid")
    actions = value["allowed_actions"]
    if not isinstance(actions, dict) or set(actions) != set(ROLES):
        raise AdditionalV2EvidenceError("Baseline roles are incomplete")
    result = {}
    for role, entries in actions.items():
        if not isinstance(entries, list) or len(entries) != len(set(entries)):
            raise AdditionalV2EvidenceError("Baseline action list is invalid")
        if any(not isinstance(entry, str) or entry not in PRIVILEGED_ACTIONS for entry in entries):
            raise AdditionalV2EvidenceError("Baseline contains an unsupported action")
        result[role] = frozenset(entries)
    return result


def _replay(events: list[dict[str, Any]], config: dict[str, dict[str, int]],
            baseline: dict[str, frozenset[str]]) -> list[dict[str, Any]]:
    expected = []
    sessions: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        if "session_ref" in event:
            sessions.setdefault(event["username"], []).append(event)

    # SESSION-001: recompute active sessions at every event instant.
    for username, records in sorted(sessions.items()):
        created = [e for e in records if e["event_type"] == "session_created"]
        endings = {e["session_ref"]: e for e in records
                   if e["event_type"] in {"session_terminated", "session_expired"}}
        for instant in sorted({_time(e) for e in records}):
            active = [e for e in created if _time(e) <= instant and
                      (e["session_ref"] not in endings or _time(endings[e["session_ref"]]) > instant)]
            limit = config["SESSION-001"]["maximum_active_sessions"]
            if len(active) > limit:
                expected.append(_record(
                    "SESSION-001", username, sorted(e["event_id"] for e in active),
                    instant.strftime("%Y-%m-%dT%H:%M:%SZ"), 1,
                    active_session_count=len(active), maximum_active_sessions=limit,
                ))
                break

    # SESSION-002: only strictly post-expiry activity is anomalous.
    expiry = {e["session_ref"]: e for e in events if e["event_type"] == "session_expired"}
    for activity in sorted((e for e in events if e["event_type"] == "session_activity"),
                           key=lambda e: (e["timestamp"], e["event_id"])):
        ended = expiry.get(activity["session_ref"])
        if ended is not None and _time(activity) > _time(ended):
            expected.append(_record(
                "SESSION-002", activity["username"],
                [ended["event_id"], activity["event_id"]], activity["timestamp"], 1,
                session_ref=activity["session_ref"],
            ))

    # SESSION-003: only complete cycles wholly contained in the rolling window count.
    for username, records in sorted(sessions.items()):
        created = {e["session_ref"]: e for e in records if e["event_type"] == "session_created"}
        terminals = sorted((e for e in records if e["event_type"] == "session_terminated"),
                           key=lambda e: (e["timestamp"], e["event_id"]))
        cfg = config["SESSION-003"]
        candidates = []
        for terminal in terminals:
            end = _time(terminal)
            start = end - timedelta(seconds=cfg["time_window_seconds"])
            members = [e for e in terminals if start <= _time(e) <= end
                       and start <= _time(created[e["session_ref"]]) <= end]
            refs = sorted({e["session_ref"] for e in members})
            if len(refs) >= cfg["minimum_sessions"]:
                candidates.append((len(refs), end, members, refs))
        if candidates:
            _, end, members, refs = min(candidates, key=lambda item: (-item[0], item[1], tuple(item[3])))
            related = sorted([e["event_id"] for e in members] +
                             [created[ref]["event_id"] for ref in refs])
            expected.append(_record(
                "SESSION-003", username, related, end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                cfg["time_window_seconds"], churned_session_count=len(refs),
                minimum_sessions=cfg["minimum_sessions"],
            ))

    # PRIV-001: denied attempts only.
    for event in sorted((e for e in events if e["event_type"] == "role_change_attempted"
                         and e["authorization_decision"] == "denied"),
                        key=lambda e: (e["timestamp"], e["event_id"])):
        expected.append(_record(
            "PRIV-001", event["target_username"], [event["event_id"]], event["timestamp"], 1,
            actor_username=event["actor_username"], role_before=event["role_before"],
            role_requested=event["role_requested"], authorization_decision="denied",
        ))

    # PRIV-002: exact change reference, matching target and strictly later allowed access.
    changes = {e["change_ref"]: e for e in events if e["event_type"] == "role_changed"}
    for access in sorted((e for e in events if e["event_type"] == "resource_accessed"
                          and e["authorization_decision"] == "allowed"),
                         key=lambda e: (e["timestamp"], e["event_id"])):
        change = changes.get(access["change_ref"])
        if (change is not None and access["username"] == change["target_username"]\n                and access["resource_class"] in RESTRICTED_RESOURCE_CLASSES\n                and _time(access) > _time(change)):
            expected.append(_record(
                "PRIV-002", access["username"], [change["event_id"], access["event_id"]],
                access["timestamp"], 1, change_ref=access["change_ref"],
                role_before=change["role_before"], role_after=change["role_after"],
                resource_class=access["resource_class"],
            ))

    # PRIV-003: compare each event with the supplied, explicitly versioned baseline.
    for event in sorted((e for e in events if e["event_type"] == "privileged_action"),
                        key=lambda e: (e["timestamp"], e["event_id"])):
        if event["action_code"] not in baseline[event["actor_role"]]:
            expected.append(_record(
                "PRIV-003", event["username"], [event["event_id"]], event["timestamp"], 1,
                actor_role=event["actor_role"], action_code=event["action_code"],
                baseline_version=1,
            ))
    return expected


def verify_additional_v2_alerts(events: Any, configuration: Any,
                                baseline: Any, alerts: Any) -> dict[str, Any]:
    """Verify the complete supplied alert set against independent replay."""
    try:
        normalized = normalize_v2_events(events)
        if not isinstance(configuration, dict) or set(configuration) != set(RULES):
            raise AdditionalV2EvidenceError("Complete v2 rule configuration is required")
        validated = {
            rule_id: validate_v2_configuration(rule_id, configuration[rule_id])
            for rule_id in RULES
        }
        validated_baseline = _baseline(baseline)
        if not isinstance(alerts, list):
            raise AdditionalV2EvidenceError("Alert set must be a list")
        supplied = []
        for alert in alerts:
            if not isinstance(alert, dict):
                raise AdditionalV2EvidenceError("Alert record is invalid")
            rule_id = alert.get("rule_id")
            validate_v2_alert(rule_id, alert)
            supplied.append(json.dumps(alert, sort_keys=True, separators=(",", ":")))
        expected = _replay(normalized, validated, validated_baseline)
        expected_json = [json.dumps(alert, sort_keys=True, separators=(",", ":")) for alert in expected]
        if sorted(supplied) != sorted(expected_json):
            supplied_records = [json.loads(item) for item in supplied]
            expected_records = [json.loads(item) for item in expected_json]
            supplied_by_rule = {}
            expected_by_rule = {}
            for record in supplied_records:
                supplied_by_rule.setdefault(record["rule_id"], []).append(record)
            for record in expected_records:
                expected_by_rule.setdefault(record["rule_id"], []).append(record)
            differences = []
            for rule_id in sorted(set(supplied_by_rule) | set(expected_by_rule)):
                left = sorted(supplied_by_rule.get(rule_id, []), key=lambda item: json.dumps(item, sort_keys=True))
                right = sorted(expected_by_rule.get(rule_id, []), key=lambda item: json.dumps(item, sort_keys=True))
                if left != right:
                    differences.append({
                        "rule_id": rule_id,
                        "supplied_count": len(left),
                        "expected_count": len(right),
                        "first_supplied": left[0] if left else None,
                        "first_expected": right[0] if right else None,
                    })
            raise AdditionalV2EvidenceError(
                "V2 evidence does not match independent replay: " +
                json.dumps(differences, sort_keys=True, separators=(",", ":"))
            )
        return {
            "contract_version": EVIDENCE_CONTRACT_VERSION,
            "rule_contract_version": CONTRACT_VERSION,
            "verified": True,
            "verified_alert_count": len(expected),
            "verified_alerts": expected,
            "limitations": [
                "Verification establishes consistency with the supplied fictional batch, configuration and baseline only.",
                "It does not authenticate event origin, baseline provenance, authorization, or malicious intent.",
            ],
        }
    except AdditionalV2EvidenceError:
        raise
    except (ValueError, TypeError, KeyError):
        raise AdditionalV2EvidenceError("V2 evidence is invalid") from None
