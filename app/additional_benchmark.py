"""Bounded measurement-only benchmark for the additional Priority 1 rules."""
from statistics import median
from time import perf_counter
from typing import Any

from app.additional_cross_rule_evaluation import _dispatch_v1, _dispatch_v2


def benchmark_additional_rules(
    events: Any, contract_version: str, baseline: Any = None,
    repeats: int = 7, max_events: int = 10_000,
) -> dict[str, Any]:
    if contract_version not in {"v1", "v2"}:
        raise ValueError("contract_version must be v1 or v2")
    if type(repeats) is not int or not 3 <= repeats <= 101:
        raise ValueError("repeats must be an integer between 3 and 101")
    if type(max_events) is not int or not 1 <= max_events <= 10_000:
        raise ValueError("max_events must be an integer between 1 and 10000")
    if not isinstance(events, (list, tuple)) or not 1 <= len(events) <= max_events:
        raise ValueError("events must be a bounded non-empty batch")
    dispatch = _dispatch_v1 if contract_version == "v1" else lambda batch: _dispatch_v2(batch, baseline)
    durations, alert_count = [], None
    for _ in range(repeats):
        started = perf_counter()
        alerts = dispatch(events)
        elapsed = perf_counter() - started
        durations.append(elapsed)
        if alert_count is None:
            alert_count = len(alerts)
        elif len(alerts) != alert_count:
            raise RuntimeError("Priority 1 output was not deterministic across benchmark repeats")
    ordered = sorted(durations)
    percentile = lambda p: ordered[min(len(ordered) - 1, max(0, int((p / 100) * len(ordered) + 0.999999) - 1))]
    med = median(durations)
    return {
        "contract_version": contract_version,
        "event_count": len(events),
        "repeat_count": repeats,
        "alert_count": alert_count,
        "minimum_seconds": min(durations),
        "median_seconds": med,
        "p95_seconds": percentile(95),
        "p99_seconds": percentile(99),
        "median_events_per_second": len(events) / med if med else None,
        "acceptance_status": "measurement_only_no_threshold_configured",
        "limitations": ["Synthetic workload only.", "No production SLO or capacity claim.", "Run on the intended local Windows environment before performance acceptance."],
    }
