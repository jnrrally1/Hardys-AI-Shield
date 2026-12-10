"""Read-only severity triage for validated additional-rule alert outputs.

Severity is copied from the detector's versioned contract. This module does
not invent risk scores, promote severity, persist alerts, or trigger response.
"""
from datetime import datetime
from typing import Any

from app.additional_rules_integration import (
    RULE_CONTRACTS, RULE_PRIORITIES, get_additional_rule_catalogue,
)

SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_GUIDANCE = {
    "low": "Monitor and review in the normal queue; confirm the synthetic context.",
    "medium": "Review the contributing synthetic events and rule explanation.",
    "high": "Prioritize analyst review; verify the contributing synthetic events.",
    "critical": "Escalate for immediate human review under the local simulation policy.",
}


class AdditionalAlertTriageError(ValueError):
    """Raised when detector output is not suitable for dashboard triage."""


def build_additional_triage_rows(alerts: Any) -> list[dict[str, Any]]:
    """Create stable, display-safe rows from validated v1-v4 detector alerts."""
    if not isinstance(alerts, list):
        raise AdditionalAlertTriageError("Alerts must be supplied as a list")
    catalogue = {item["rule_id"]: item for item in get_additional_rule_catalogue()}
    rows = []
    for alert in alerts:
        if not isinstance(alert, dict):
            raise AdditionalAlertTriageError("Every alert must be a validated alert object")
        rule_id = alert.get("rule_id")
        severity = alert.get("severity")
        timestamp = alert.get("detection_timestamp")
        event_ids = alert.get("related_event_ids")
        if rule_id not in RULE_CONTRACTS or rule_id not in catalogue:
            raise AdditionalAlertTriageError("Alert rule is not registered in the additional-rule catalogue")
        if not isinstance(severity, str) or severity not in SEVERITIES:
            raise AdditionalAlertTriageError("Alert severity is not supported")
        if not isinstance(timestamp, str) or not timestamp:
            raise AdditionalAlertTriageError("Alert detection timestamp is missing")
        try:
            parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            raise AdditionalAlertTriageError("Alert detection timestamp must be ISO-8601") from None
        if ("T" not in timestamp or parsed_timestamp.tzinfo is None
                or parsed_timestamp.utcoffset() is None):
            raise AdditionalAlertTriageError("Alert detection timestamp must include a timezone")
        message = alert.get("message", "")
        if not isinstance(message, str):
            raise AdditionalAlertTriageError("Alert message must be a string")
        if (not isinstance(event_ids, list) or not event_ids
                or any(not isinstance(item, str) or not item for item in event_ids)
                or len(event_ids) != len(set(event_ids))):
            raise AdditionalAlertTriageError("Alert event references are invalid")
        rows.append({
            "rule_id": rule_id,
            "priority": RULE_PRIORITIES[rule_id],
            "contract_version": RULE_CONTRACTS[rule_id],
            "severity": severity,
            "review_guidance": _GUIDANCE[severity],
            "detection_timestamp": timestamp,
            "related_event_count": len(event_ids),
            "related_event_ids": sorted(event_ids),
            "message": message,
        })
    return sorted(rows, key=lambda row: (
        {"critical": 0, "high": 1, "medium": 2, "low": 3}[row["severity"]],
        row["priority"], row["detection_timestamp"], row["rule_id"],
        tuple(row["related_event_ids"]),
    ))
