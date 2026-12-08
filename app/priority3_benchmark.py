"""Bounded measurement-only benchmark for the Priority 3 dispatcher."""
from statistics import median
from time import perf_counter
from typing import Any

from app.event_contract_v4 import normalize_v4_events
from app.priority3_dispatch import detect_all_priority3_rules


def benchmark_priority3_rules(
    events: Any, repeats: int = 7, max_events: int = 10_000,
) -> dict[str, Any]:
    if type(repeats) is not int or not 3 <= repeats <= 101:
        raise ValueError("repeats must be an integer between 3 and 101")
    if type(max_events) is not int or not 1 <= max_events <= 10_000:
        raise ValueError("max_events must be an integer between 1 and 10000")
    normalized = normalize_v4_events(events)
    if len(normalized) > max_events:
        raise ValueError("event batch exceeds max_events")
    durations, alert_count = [], None
    for _ in range(repeats):
        started = perf_counter()
        alerts = detect_all_priority3_rules(normalized)
        durations.append(perf_counter() - started)
        if alert_count is None:
            alert_count = len(alerts)
        elif len(alerts) != alert_count:
            raise RuntimeError("Priority 3 output was not deterministic across benchmark repeats")
    ordered = sorted(durations)
    percentile = lambda p: ordered[min(len(ordered) - 1, max(0, int((p / 100) * len(ordered) + 0.999999) - 1))]
    med = median(durations)
    return {
        "event_count": len(normalized),
        "repeat_count": repeats,
        "alert_count": alert_count,
        "minimum_seconds": min(durations),
        "median_seconds": med,
        "p95_seconds": percentile(95),
        "p99_seconds": percentile(99),
        "median_events_per_second": len(normalized) / med if med else None,
        "acceptance_status": "measurement_only_no_threshold_configured",
        "limitations": ["Synthetic workload only.", "No production SLO or capacity claim.", "Run on the intended local Windows environment before performance acceptance."],
    }
