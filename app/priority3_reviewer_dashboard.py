"""Read-only reviewer summaries for standalone Priority 3 evidence sets."""
from pathlib import Path
from typing import Any

from app.priority3_evidence_store import (
    list_priority3_evidence_sets, verify_priority3_evidence_set,
)


def priority3_reviewer_view(database_path: str | Path, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """Summarize v4 evidence without modifying the store or implying provenance."""
    rows = list_priority3_evidence_sets(database_path, limit=limit, offset=offset)
    reviewed = []
    for row in rows:
        result = verify_priority3_evidence_set(database_path, row["evidence_set_id"])
        reviewed.append({
            "evidence_set_id": row["evidence_set_id"],
            "created_at": row["created_at"],
            "event_count": row["event_count"],
            "alert_count": row["alert_count"],
            "verification_status": result["status"],
            "verification_method": result.get("verification_method", "unavailable"),
            "authenticity": result.get("authenticity", "unavailable"),
            "authorization": result.get("authorization", "unavailable"),
            "provenance": result.get("provenance", "not_established"),
        })
    return {
        "contract_version": "priority3-reviewer-view-v1",
        "read_only": True,
        "items": reviewed,
        "limitations": [
            "Verification checks local digests and same-implementation deterministic replay only.",
            "Authenticity, authorization and trusted provenance are not established.",
            "Findings are advisory synthetic indicators, not proof of malicious activity.",
        ],
    }
