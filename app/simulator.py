"""Create fictional sign-in events for local development only."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4


def generate_sample_events() -> list[dict[str, Any]]:
    """Return fixed-time fictional events with unique IDs across every generated batch."""
    start = datetime(2026, 1, 15, 9, 0, 0, tzinfo=timezone.utc)
    batch_id = uuid4().hex
    return [
        {
            "event_id": f"SIM-{batch_id}-{index:04d}",
            "username": "fictional_user_01",
            "event_type": "login_failed",
            "simulated_source_id": "sim_src_01",
            "timestamp": (start + timedelta(seconds=index - 1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "simulated": True,
        }
        for index in range(1, 4)
    ]
