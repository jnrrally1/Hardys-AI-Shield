"""Read-only reviewer summaries for standalone Priority 2 evidence sets."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.priority2_evidence_store import (
    Priority2StoreError, list_priority2_evidence_sets, verify_priority2_evidence_set,
)


def priority2_reviewer_view(database_path: str | Path, limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """Summarize stored v3 evidence without modifying the database or implying provenance."""
    rows = list_priority2_evidence_sets(database_path, limit=limit, offset=offset)
    reviewed = []
    for row in rows:
        result = verify_priority2_evidence_set(database_path, row["evidence_set_id"])
        reviewed.append({
            "evidence_set_id": row["evidence_set_id"],
            "created_at": row["created_at"],
            "event_count": row["event_count"],
            "alert_count": row["alert_count"],
            "verification_status": result["status"],
            "authenticity": result.get("authenticity", "unavailable"),
            "authorization": result.get("authorization", "unavailable"),
            "provenance": result.get("provenance", "not_established"),
        })
    return {
        "contract_version": "priority2-reviewer-view-v1",
        "read_only": True,
        "items": reviewed,
        "limitations": [
            "Verification checks local digests and independent replay only.",
            "Authenticity, authorization and provenance are not established.",
            "Findings are advisory synthetic indicators, not proof of malicious activity.",
        ],
    }
