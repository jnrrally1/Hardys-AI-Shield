"""Deterministic synthetic workloads for offline performance evaluation."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from app.log_parser import normalize_events

WORKLOAD_SEED = 20261208
BASE_TIME = datetime(2026, 3, 1, 9, 0, 0, tzinfo=timezone.utc)
WORKLOAD_KINDS = ("sparse", "dense", "mixed", "same_timestamp")


def _event(number: int, username: str, event_type: str, source: str, offset: int) -> dict[str, Any]:
    timestamp = BASE_TIME + timedelta(seconds=offset)
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "username": username,
        "event_type": event_type,
        "simulated_source_id": source,
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


def _pattern(kind: str, index: int) -> tuple[str, str, str, int]:
    """Return a deterministic event pattern; no pseudo-random state is involved."""
    account = f"fictional_user_{(index % 5) + 1:02d}"
    source = f"sim_src_{(index % 3) + 1:02d}"
    if kind == "sparse":
        # User 04 accepts all simulated sources and all UTC hours.
        return "fictional_user_04", "login_success", "sim_src_02", index
    if kind == "dense":
        patterns = (
            ("fictional_user_01", "login_failed", "sim_src_01", index),
            ("fictional_user_02", "login_failed", "sim_src_01", index),
            ("fictional_user_03", "login_failed", "sim_src_01", index),
            ("fictional_user_01", "mfa_failed", "sim_src_01", index),
            ("fictional_user_02", "password_reset_requested", "sim_src_02", index),
            ("fictional_user_04", "login_success", "sim_src_02", index),
            ("fictional_user_01", "login_success", "sim_src_02", index),
            ("fictional_user_05", "account_locked", "sim_src_03", index),
        )
        return patterns[index % len(patterns)]
    if kind == "same_timestamp":
        return account, "login_failed", source, 0
    # Mixed workload includes baseline-conforming successes and several event types.
    event_types = (
        "login_success", "login_failed", "mfa_failed",
        "password_reset_requested", "account_locked",
    )
    if index % 5 == 0:
        return "fictional_user_04", "login_success", "sim_src_02", index
    return account, event_types[index % len(event_types)], source, index


def build_workload(kind: str, event_count: int, seed: int = WORKLOAD_SEED) -> dict[str, Any]:
    """Build and validate one deterministic synthetic workload and manifest.

    The seed is recorded for reproducibility and manifest identity. The generator
    deliberately uses a deterministic index mapping rather than random sampling.
    """
    if kind not in WORKLOAD_KINDS:
        raise ValueError("Unsupported workload kind")
    if type(event_count) is not int or not 1 <= event_count <= 20_000:
        raise ValueError("event_count must be an integer between 1 and 20000")
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a non-negative integer")

    events = [
        _event(index + 1, *_pattern(kind, index))
        for index in range(event_count)
    ]
    normalized = normalize_events(events)
    canonical = json.dumps(
        normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    manifest = {
        "workload_kind": kind,
        "seed": seed,
        "event_count": len(normalized),
        "event_type_counts": {
            event_type: sum(event["event_type"] == event_type for event in normalized)
            for event_type in sorted({event["event_type"] for event in normalized})
        },
        "distinct_account_count": len({event["username"] for event in normalized}),
        "distinct_source_count": len({event["simulated_source_id"] for event in normalized}),
        "dataset_sha256": digest,
        "timestamp_policy": "fixed UTC base; deterministic offsets",
        "synthetic_only": True,
    }
    return {"events": normalized, "manifest": manifest}
