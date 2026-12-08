"""Combined Priority 3 detector dispatch with strict alert-contract validation."""
from typing import Any

from app.event_contract_v4 import normalize_v4_events
from app.priority3_detections import (
    detect_priority3_infrastructure_rules, detect_priority3_availability_rules,
    detect_priority3_integrity_rules, detect_priority3_monitoring_rules,
)
from app.priority3_rule_contract import validate_priority3_alert


def _scope(alert: dict[str, Any]) -> str:
    for field in ("service_ref", "dependency_ref", "artifact_ref", "stream_ref",
                  "evidence_ref", "policy_ref", "telemetry_source_ref", "alert_fingerprint"):
        if field in alert:
            return alert[field]
    return ""


def detect_all_priority3_rules(events: Any) -> list[dict[str, Any]]:
    """Run all 20 Priority 3 rules and validate every emitted alert."""
    batch = normalize_v4_events(events)
    alerts = (
        detect_priority3_infrastructure_rules(batch)
        + detect_priority3_availability_rules(batch)
        + detect_priority3_integrity_rules(batch)
        + detect_priority3_monitoring_rules(batch)
    )
    validated = [validate_priority3_alert(alert) for alert in alerts]
    return sorted(validated, key=lambda a: (
        a["rule_id"], a["detection_timestamp"], _scope(a),
        tuple(a["related_event_ids"]),
    ))
