"""Deterministic overlap grouping and duplicate suppression for synthetic alerts.

This layer consumes detector outputs; it does not parse events, run detectors,
or replace any versioned event/alert contract. Callers must obtain alerts from
the existing validated dispatchers and label each batch with its contract.
"""
from __future__ import annotations
from bisect import bisect_right
from collections import defaultdict
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any

SUPPORTED_CONTRACTS = frozenset({"v1", "v2", "v3", "v4"})
MAX_INPUT_ALERTS = 10_000
MAX_UNIQUE_ALERTS = 1_000
MAX_EVENT_REFS_PER_ALERT = 500
MAX_WINDOW_SECONDS = 3_600
_EVENT_REF = re.compile(r"SIM[A-Za-z0-9_-]{3,120}\Z")
_RULE_ID = re.compile(r"[A-Z]{2,8}-[0-9]{3}\Z")


class AlertOverlapError(ValueError):
    """Raised when alert envelopes or aggregation bounds are invalid."""


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise AlertOverlapError("Alert timestamp is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AlertOverlapError("Alert timestamp is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AlertOverlapError("Alert timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _normalise(envelopes: Any) -> list[dict[str, Any]]:
    if not isinstance(envelopes, list) or not envelopes:
        raise AlertOverlapError("A non-empty list of validated alert envelopes is required")
    if len(envelopes) > MAX_INPUT_ALERTS:
        raise AlertOverlapError("Input alert limit exceeded")
    records = []
    for envelope in envelopes:
        if not isinstance(envelope, dict) or set(envelope) != {"contract_version", "alert"}:
            raise AlertOverlapError("Alert envelope fields are invalid")
        contract, alert = envelope["contract_version"], envelope["alert"]
        if not isinstance(contract, str) or contract not in SUPPORTED_CONTRACTS or not isinstance(alert, dict):
            raise AlertOverlapError("Alert contract version or payload is invalid")
        if not {"rule_id", "related_event_ids", "detection_timestamp"}.issubset(alert):
            raise AlertOverlapError("Alert is missing common validated fields")
        rule_id, refs = alert["rule_id"], alert["related_event_ids"]
        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
            raise AlertOverlapError("Alert rule identifier is invalid")
        if not isinstance(refs, list) or not refs or len(refs) > MAX_EVENT_REFS_PER_ALERT:
            raise AlertOverlapError("Alert event references are invalid")
        if any(not isinstance(ref, str) or not _EVENT_REF.fullmatch(ref) for ref in refs):
            raise AlertOverlapError("Alert event reference is invalid")
        if len(refs) != len(set(refs)):
            raise AlertOverlapError("Alert event references must be unique")
        timestamp = _timestamp(alert["detection_timestamp"])
        payload = deepcopy(alert)
        identity = {"contract_version": contract, "rule_id": rule_id,
                    "event_ids": sorted(refs), "detection_timestamp": timestamp.isoformat(),
                    "alert_payload": payload}
        try:
            canonical_identity = json.dumps(
                identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
        except (TypeError, ValueError) as exc:
            raise AlertOverlapError("Alert payload must contain JSON-compatible values") from exc
        fingerprint = hashlib.sha256(canonical_identity.encode("utf-8")).hexdigest()
        records.append({"contract_version": contract, "rule_id": rule_id,
                        "event_ids": sorted(refs), "timestamp": timestamp,
                        "alert": payload, "fingerprint": fingerprint})
    # One synthetic event identifier belongs to exactly one contract family.
    event_contracts: dict[str, str] = {}
    for record in records:
        for event_id in record["event_ids"]:
            previous_contract = event_contracts.setdefault(event_id, record["contract_version"])
            if previous_contract != record["contract_version"]:
                raise AlertOverlapError("An event ID cannot be reused across contract versions")

    return records


def aggregate_overlapping_alerts(
    envelopes: Any, *, correlation_window_seconds: int = 300,
) -> dict[str, Any]:
    """Deduplicate repeats, then group alerts sharing event references.

    Grouping is transitive: alerts connect through shared-event links, with
    every link constrained by the configured time window.
    """
    if type(correlation_window_seconds) is not int or not 1 <= correlation_window_seconds <= MAX_WINDOW_SECONDS:
        raise AlertOverlapError("Correlation window must be an integer from 1 to 3600 seconds")
    records = _normalise(envelopes)
    by_fingerprint: dict[str, dict[str, Any]] = {}
    duplicate_observations = 0
    for record in records:
        existing = by_fingerprint.get(record["fingerprint"])
        if existing is None:
            by_fingerprint[record["fingerprint"]] = {**record, "duplicate_count": 0}
        else:
            existing["duplicate_count"] += 1
            duplicate_observations += 1
    unique = sorted(by_fingerprint.values(), key=lambda item: (
        item["timestamp"], item["contract_version"], item["rule_id"], item["fingerprint"]))
    if len(unique) > MAX_UNIQUE_ALERTS:
        raise AlertOverlapError("Unique alert limit exceeded")

    parent = list(range(len(unique)))
    component_start = [item["timestamp"] for item in unique]
    component_end = [item["timestamp"] for item in unique]

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        a, b = find(left), find(right)
        if a == b:
            return
        root, other = min(a, b), max(a, b)
        merged_start = min(component_start[a], component_start[b])
        merged_end = max(component_end[a], component_end[b])
        # Bound the complete component, not only its pairwise links.
        if (merged_end - merged_start).total_seconds() > correlation_window_seconds:
            return
        parent[other] = root
        component_start[root] = merged_start
        component_end[root] = merged_end

    event_masks: dict[str, int] = {}
    timestamps = [item["timestamp"] for item in unique]
    for index, item in enumerate(unique):
        for event_id in item["event_ids"]:
            event_masks[event_id] = event_masks.get(event_id, 0) | (1 << index)

    # Remember every pair once. A rejected union can never become valid later:
    # component time spans only stay the same or grow as components merge.
    # Bit masks let later shared event IDs skip already-attempted pairs without
    # enumerating the same dense pair sets over and over.
    seen_rights = [0] * len(unique)
    for event_mask in event_masks.values():
        remaining = event_mask
        while remaining:
            left_bit = remaining & -remaining
            left = left_bit.bit_length() - 1
            remaining ^= left_bit

            upper = bisect_right(
                timestamps,
                unique[left]["timestamp"] + timedelta(seconds=correlation_window_seconds),
                lo=left + 1,
            )
            later_window = ((1 << upper) - 1) ^ ((1 << (left + 1)) - 1)
            candidates = event_mask & later_window & ~seen_rights[left]
            while candidates:
                right_bit = candidates & -candidates
                right = right_bit.bit_length() - 1
                candidates ^= right_bit
                seen_rights[left] |= right_bit
                union(left, right)

    components: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for index, item in enumerate(unique):
        components[find(index)].append(item)
    incidents = []
    for members in components.values():
        members.sort(key=lambda item: (item["timestamp"], item["rule_id"], item["fingerprint"]))
        event_ids = sorted({ref for item in members for ref in item["event_ids"]})
        rule_ids = sorted({item["rule_id"] for item in members})
        contracts = sorted({item["contract_version"] for item in members})
        fingerprints = sorted(item["fingerprint"] for item in members)
        incident_key = hashlib.sha256(
            json.dumps(fingerprints, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        incidents.append({
            "incident_id": "SIMINC-" + incident_key[:24],
            "status": "advisory_review",
            "alert_count": len(members),
            "duplicate_observations_suppressed": sum(item["duplicate_count"] for item in members),
            "rule_ids": rule_ids,
            "contract_versions": contracts,
            "related_event_ids": event_ids,
            "first_seen": members[0]["timestamp"].isoformat(),
            "last_seen": members[-1]["timestamp"].isoformat(),
            "alerts": [{"contract_version": item["contract_version"],
                        "rule_id": item["rule_id"], "related_event_ids": item["event_ids"],
                        "duplicate_count": item["duplicate_count"], "alert": item["alert"]}
                       for item in members],
        })
    incidents.sort(key=lambda item: (item["first_seen"], item["incident_id"]))
    return {
        "status": "complete", "contract": "synthetic-alert-overlap-v1",
        "correlation_window_seconds": correlation_window_seconds,
        "input_alert_count": len(records), "unique_alert_count": len(unique),
        "duplicate_observations_suppressed": duplicate_observations,
        "incident_count": len(incidents), "incidents": incidents,
        "limitations": [
            "Inputs must already be validated outputs from their own v1-v4 detector dispatchers; this layer does not validate native alert contracts.",
            "An event ID may belong to only one contract version; cross-contract ID reuse is rejected before grouping.",
            "Only shared synthetic event references within the same contract create links; distinct references are not joined by username, source, or temporal proximity alone.",
            "Every incident component is bounded by its complete first-to-last timestamp span, not merely by pairwise links.",
            "Incident IDs are deterministic grouping keys, not signatures, provenance, or proof of authenticity.",
            "Duplicate suppression preserves the original alert and duplicate count inside the incident; it does not delete evidence.",
            "All incidents are advisory review records; no blocking, remediation, or live-system action occurs.",
        ],
    }
