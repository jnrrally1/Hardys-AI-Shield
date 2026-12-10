"""Offline performance measurement for Priority 2 synthetic v3 batches.

No network calls, live traffic, fixed performance promises, or automatic blocking.
"""
from __future__ import annotations

from statistics import median
from time import perf_counter
from typing import Any

from app.event_contract_v3 import normalize_v3_events
from app.priority2_evaluation import detect_all_priority2_rules


class Priority2BenchmarkError(ValueError):
    """Invalid benchmark configuration or synthetic input."""


def benchmark_priority2_rules(
    events: Any, *, repeats: int = 7, max_events: int = 10_000,
) -> dict[str, Any]:
    """Measure end-to-end all-rule detector latency on one synthetic event batch."""
    normalized = normalize_v3_events(events)
    if type(repeats) is not int or not 3 <= repeats <= 101:
        raise Priority2BenchmarkError("repeats must be an integer between 3 and 101")
    if type(max_events) is not int or not 1 <= max_events <= 10_000:
        raise Priority2BenchmarkError("max_events must be an integer between 1 and 10000")
    if len(normalized) > max_events:
        raise Priority2BenchmarkError("Synthetic batch exceeds the configured event bound")

    durations = []
    alert_count = None
    for _ in range(repeats):
        start = perf_counter()
        alerts = detect_all_priority2_rules(normalized)
        elapsed = perf_counter() - start
        durations.append(elapsed)
        if alert_count is None:
            alert_count = len(alerts)
        elif alert_count != len(alerts):
            raise Priority2BenchmarkError("Detector output was not deterministic across repeats")

    ordered = sorted(durations)
    def percentile(fraction: float) -> float:
        index = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * fraction + 0.999999)))
        return ordered[index]

    p50 = median(ordered)
    p95 = percentile(0.95)
    p99 = percentile(0.99)
    return {
        "benchmark_contract_version": "priority2-offline-benchmark-v1",
        "mode": "offline_synthetic_only",
        "event_count": len(normalized),
        "rule_count": 30,
        "repeat_count": repeats,
        "alert_count": alert_count,
        "latency_seconds": {"min": min(ordered), "median": p50, "p95": p95, "p99": p99},
        "throughput_events_per_second_median": len(normalized) / p50 if p50 > 0 else None,
        "acceptance_status": "measurement_only_no_threshold_configured",
        "limitations": [
            "Results depend on the runner, Python version, workload mix and host load.",
            "This microbenchmark does not establish production capacity or latency SLOs.",
            "Only explicitly synthetic contract-v3 events are accepted.",
        ],
    }
