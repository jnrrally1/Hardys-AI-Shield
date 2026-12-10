"""Deterministic replay verifier for Priority 3 v4 synthetic evidence."""
import json
from typing import Any

from app.event_contract_v4 import normalize_v4_events
from app.priority3_dispatch import detect_all_priority3_rules
from app.priority3_rule_contract import validate_priority3_alert


class Priority3EvidenceError(ValueError):
    """Priority 3 evidence does not match the v4 replay."""


EVIDENCE_CONTRACT_VERSION = "priority3-evidence-v1"


def verify_priority3_batch(events: Any, alerts: Any) -> dict[str, Any]:
    """Validate alert contracts and compare them with a fresh deterministic replay.

    This replay uses the same detector implementation; it is not an independent
    implementation, authenticated source, or proof of event provenance.
    """
    try:
        normalized = normalize_v4_events(events)
        if not isinstance(alerts, list) or len(alerts) > 10_000:
            raise Priority3EvidenceError("Priority 3 alerts must be a bounded list")
        supplied = [
            json.dumps(validate_priority3_alert(alert), sort_keys=True, separators=(",", ":"))
            for alert in alerts
        ]
        expected = detect_all_priority3_rules(normalized)
        expected_json = [
            json.dumps(validate_priority3_alert(alert), sort_keys=True, separators=(",", ":"))
            for alert in expected
        ]
        if sorted(supplied) != sorted(expected_json):
            raise Priority3EvidenceError("Priority 3 evidence does not match deterministic replay")
        return {
            "contract_version": EVIDENCE_CONTRACT_VERSION,
            "verified": True,
            "verified_alert_count": len(expected),
            "verified_alerts": expected,
            "verification_method": "same_implementation_deterministic_replay",
            "limitations": [
                "Replay consistency is checked using the same Priority 3 detector implementation.",
                "Authenticity, authorization, trusted provenance and an independent source of truth are not established.",
                "SHA-256 digests detect later changes relative to stored values only.",
            ],
        }
    except Priority3EvidenceError:
        raise
    except (TypeError, ValueError, KeyError):
        raise Priority3EvidenceError("Priority 3 evidence is invalid") from None
