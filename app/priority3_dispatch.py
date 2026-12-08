"""Combined Priority 3 detector dispatch with strict alert-contract validation."""
from typing import Any

from app.event_contract_v4 import normalize_v4_events
from app.priority3_detections import (
    detect_priority3_infrastructure_rules, detect_priority3_availability_rules,
    detect_priority3_integrity_rules, detect_priority3_monitoring_rules,
)
from app.priority3_rule_contract import validate_priority3_alert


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
        a["rule_id"], a["detection_timestamp"],
        a.get("service_ref", a.get("dependency_ref", a.get("artifact_ref",
        a.get("stream_ref", a.get("evidence_ref", a.get("policy_ref",
        a.get("telemetry_source_ref", a.get("alert_fingerprint", ""))))))),
        tuple(a["related_event_ids"]),
    ))
