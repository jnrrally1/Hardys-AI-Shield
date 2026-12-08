"""Read-only reviewer adapter for independently verified additional-rule evidence."""

from typing import Any

from app.additional_evidence_store import load_verified_additional_batch


def get_verified_additional_alerts(database_path: Any, batch_id: str) -> dict[str, Any]:
    """Return only alerts that pass read-time replay verification.

    The adapter exposes no write methods and never reads the legacy dashboard DB.
    """
    result = load_verified_additional_batch(database_path, batch_id)
    return {
        "batch_id": result["batch_id"],
        "contract_version": result["contract_version"],
        "created_at": result["created_at"],
        "verified": result["verified"],
        "alert_count": result["verified_alert_count"],
        "alerts": result["verified_alerts"],
        "limitations": result["limitations"],
    }
