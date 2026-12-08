"""Reproducible offline detector and evidence-pipeline microbenchmarks.

The runner uses synthetic events only. Persistence operations receive fresh,
explicit temporary database paths; no project/default database is opened.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_multiple_account_failures,
    detect_repeated_failed_logins,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
    detect_unusual_logins,
)
from app.detection_batches import create_fresh_batch_database, persist_detection_batch
from app.evidence_store import (
    create_fresh_evidence_database,
    persist_detection_evidence_set,
    verify_detection_evidence_set,
)
from app.evidence_verifier import (
    build_detection_evidence,
    verify_detection_evidence_batch,
)
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.log_parser import normalize_events
from app.performance_workloads import WORKLOAD_KINDS, WORKLOAD_SEED, build_workload

RULE_IDS = (
    "AUTH-001", "AUTH-002", "AUTH-003",
    "ACCOUNT-001", "ACCOUNT-002", "ACCOUNT-003",
)
DEFAULT_CONFIGURATION = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}
_DETECTORS: dict[str, Callable[..., list[dict[str, Any]]]] = {
    "AUTH-001": detect_repeated_failed_logins,
    "AUTH-002": detect_multiple_account_failures,
    "AUTH-003": detect_unusual_logins,
    "ACCOUNT-001": detect_repeated_mfa_failures,
    "ACCOUNT-002": detect_repeated_password_reset_requests,
    "ACCOUNT-003": detect_account_lock_after_auth_failures,
}


def _run_rule(rule_id: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    detector = _DETECTORS[rule_id]
    if rule_id == "AUTH-001":
        return detector(events, threshold=3, time_window_seconds=300)
    if rule_id == "AUTH-002":
        return detector(events, minimum_accounts=3, time_window_seconds=300)
    if rule_id == "AUTH-003":
        return detector(events, FICTIONAL_LOGIN_BASELINES_V1)
    if rule_id == "ACCOUNT-001":
        return detector(events, threshold=3, time_window_seconds=600)
    if rule_id == "ACCOUNT-002":
        return detector(events, threshold=3, time_window_seconds=3600)
    return detector(events, minimum_failures=3, time_window_seconds=300)


def _run_all(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    return {rule_id: _run_rule(rule_id, events) for rule_id in RULE_IDS}


def _all_alerts(by_rule: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    return [alert for rule_id in RULE_IDS for alert in by_rule[rule_id]]


def _p95_nearest_rank(samples: list[int]) -> int:
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _summarize(samples: list[int], event_count: int) -> dict[str, Any]:
    median_ns = int(statistics.median(samples))
    return {
        "repetitions": len(samples),
        "raw_elapsed_ns": samples,
        "median_ns": median_ns,
        "minimum_ns": min(samples),
        "maximum_ns": max(samples),
        "p95_nearest_rank_ns": _p95_nearest_rank(samples),
        "events_per_second_at_median": (
            round(event_count * 1_000_000_000 / median_ns, 3) if median_ns else None
        ),
    }


def _measure(
    operation_id: str,
    operation: Callable[[], Any],
    event_count: int,
    warmups: int,
    repetitions: int,
    cutoff_seconds: float,
    *,
    prepare: Callable[[], tuple[Callable[[], Any], Callable[[], None]]] | None = None,
) -> dict[str, Any]:
    samples: list[int] = []
    correctness = True
    cutoff_hit = False
    for index in range(warmups + repetitions):
        timed_operation = operation
        cleanup = None
        if prepare is not None:
            timed_operation, cleanup = prepare()
        try:
            started = time.perf_counter_ns()
            result = timed_operation()
            elapsed = time.perf_counter_ns() - started
        finally:
            if cleanup is not None:
                cleanup()
        if result is False:
            correctness = False
            raise RuntimeError(f"Correctness assertion failed for {operation_id}")
        if index < warmups:
            continue
        samples.append(elapsed)
        if elapsed > cutoff_seconds * 1_000_000_000:
            cutoff_hit = True
            break
    summary = _summarize(samples, event_count) if samples else None
    return {
        "operation": operation_id,
        "status": "cutoff" if cutoff_hit else "measured",
        "correctness": correctness,
        "cutoff_seconds": cutoff_seconds,
        "summary": summary,
    }


def _fresh_v3_database(root: Path, label: str) -> Path:
    path = root / f"{label}-{uuid.uuid4().hex}.sqlite3"
    create_fresh_batch_database(path)
    return path


def _fresh_v4_database(root: Path, label: str) -> Path:
    path = root / f"{label}-{uuid.uuid4().hex}.sqlite3"
    create_fresh_evidence_database(path)
    return path


def _seed_v3_batch(events: list[dict[str, Any]], alerts: list[dict[str, Any]], root: Path):
    path = _fresh_v3_database(root, "source-v3")
    batch_id = str(uuid.uuid4())
    persisted = persist_detection_batch(
        path, batch_id, events, alerts, created_at="2026-03-01T09:00:00Z",
    )
    return path, batch_id, persisted


def _seed_v4_evidence(events, records, configuration, baselines, root):
    source_path, batch_id, _ = _seed_v3_batch(events, _all_alerts(_run_all(events)), root)
    evidence_path = _fresh_v4_database(root, "verify-v4")
    stored = persist_detection_evidence_set(
        evidence_path, source_path, batch_id, records, configuration, baselines,
    )
    return evidence_path, source_path, stored["evidence_set_id"]


def _benchmark_persistence_v3(events, alerts, event_count, warmups, repetitions, cutoff):
    def prepare():
        folder = tempfile.TemporaryDirectory(prefix="ugshield-bench-v3-")
        path = _fresh_v3_database(Path(folder.name), "target-v3")
        def operation():
            result = persist_detection_batch(
                path, str(uuid.uuid4()), events, alerts,
                created_at="2026-03-01T09:00:00Z",
            )
            return result.get("event_count") == event_count
        return operation, folder.cleanup
    return _measure("schema_v3_batch_persistence", lambda: True, event_count,
                    warmups, repetitions, cutoff, prepare=prepare)


def _benchmark_persistence_v4(events, records, configuration, baselines,
                              event_count, warmups, repetitions, cutoff):
    source_path_holder = {}
    with tempfile.TemporaryDirectory(prefix="ugshield-bench-v4-source-") as folder:
        root = Path(folder)
        source_path, batch_id, _ = _seed_v3_batch(
            events, _all_alerts(_run_all(events)), root,
        )
        # The source DB is retained for the duration of this operation's samples.
        source_path_holder["path"] = str(source_path)
        def prepare():
            target_folder = tempfile.TemporaryDirectory(prefix="ugshield-bench-v4-target-")
            target = _fresh_v4_database(Path(target_folder.name), "target-v4")
            def operation():
                result = persist_detection_evidence_set(
                    target, source_path_holder["path"], batch_id, records,
                    configuration, baselines,
                )
                return bool(result.get("evidence_set_id"))
            return operation, target_folder.cleanup
        return _measure("schema_v4_evidence_persistence", lambda: True, event_count,
                        warmups, repetitions, cutoff, prepare=prepare)


def _benchmark_verification(events, records, configuration, baselines,
                            event_count, warmups, repetitions, cutoff):
    with tempfile.TemporaryDirectory(prefix="ugshield-bench-verify-") as folder:
        evidence_path, source_path, evidence_set_id = _seed_v4_evidence(
            events, records, configuration, baselines, Path(folder),
        )
        def operation():
            result = verify_detection_evidence_set(
                evidence_path, evidence_set_id, batch_database_path=source_path,
            )
            return result.get("status") in {
                "verified", "verified_replay_internal_digests_only",
            } and result.get("replay_status") == "matched" and result.get("external_batch_comparison") == "matched"
        return _measure("schema_v4_evidence_verification_external_compare",
                        operation, event_count, warmups, repetitions, cutoff)


def benchmark_workload(
    kind: str,
    event_count: int,
    *,
    seed: int = WORKLOAD_SEED,
    warmups: int = 2,
    repetitions: int = 7,
    cutoff_seconds: float = 30.0,
) -> dict[str, Any]:
    """Run detector and evidence operations against one deterministic workload."""
    if type(warmups) is not int or warmups < 0:
        raise ValueError("warmups must be a non-negative integer")
    if type(repetitions) is not int or repetitions < 1:
        raise ValueError("repetitions must be a positive integer")
    if isinstance(cutoff_seconds, bool) or not isinstance(cutoff_seconds, (int, float)) or cutoff_seconds <= 0:
        raise ValueError("cutoff_seconds must be positive")
    fixture = build_workload(kind, event_count, seed)
    events = normalize_events(fixture["events"])
    # Fixture construction and strict parsing are deliberately outside timed regions.
    detector_results = _run_all(events)
    alerts = _all_alerts(detector_results)
    records = build_detection_evidence(
        events, DEFAULT_CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
    )
    replay = verify_detection_evidence_batch(
        events, records, DEFAULT_CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
    )
    if replay.get("replay_status") != "matched":
        raise RuntimeError("Pre-benchmark independent evidence replay did not match")

    operations = []
    for rule_id in RULE_IDS:
        operations.append(_measure(
            f"detector_{rule_id.lower().replace('-', '_')}",
            lambda rule_id=rule_id: _run_rule(rule_id, events) == detector_results[rule_id],
            event_count, warmups, repetitions, float(cutoff_seconds),
        ))
    operations.append(_measure(
        "aggregate_six_rule_detection",
        lambda: _run_all(events) == detector_results,
        event_count, warmups, repetitions, float(cutoff_seconds),
    ))
    operations.append(_measure(
        "evidence_v2_record_construction",
        lambda: build_detection_evidence(
            events, DEFAULT_CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        ) == records,
        event_count, warmups, repetitions, float(cutoff_seconds),
    ))
    operations.append(_measure(
        "independent_internal_evidence_replay",
        lambda: verify_detection_evidence_batch(
            events, records, DEFAULT_CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        ).get("replay_status") == "matched",
        event_count, warmups, repetitions, float(cutoff_seconds),
    ))
    operations.append(_benchmark_persistence_v3(
        events, alerts, event_count, warmups, repetitions, float(cutoff_seconds),
    ))
    operations.append(_benchmark_persistence_v4(
        events, records, DEFAULT_CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        event_count, warmups, repetitions, float(cutoff_seconds),
    ))
    operations.append(_benchmark_verification(
        events, records, DEFAULT_CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        event_count, warmups, repetitions, float(cutoff_seconds),
    ))

    return {
        "workload": fixture["manifest"],
        "correctness_preflight": {
            "strict_parser": "passed",
            "independent_evidence_replay": replay.get("replay_status"),
            "detector_alert_count": len(alerts),
            "evidence_record_count": len(records),
        },
        "operations": operations,
    }


def run_benchmark(
    sizes: tuple[int, ...] = (100, 500, 1000, 2000),
    kinds: tuple[str, ...] = WORKLOAD_KINDS,
    *,
    seed: int = WORKLOAD_SEED,
    warmups: int = 2,
    repetitions: int = 7,
    cutoff_seconds: float = 30.0,
) -> dict[str, Any]:
    """Run the requested workload matrix and capture execution environment."""
    if not sizes or any(type(size) is not int or not 1 <= size <= 20_000 for size in sizes):
        raise ValueError("sizes must contain integers between 1 and 20000")
    if not kinds or any(kind not in WORKLOAD_KINDS for kind in kinds):
        raise ValueError("kinds must be selected from the supported workload kinds")
    results = []
    for kind in kinds:
        for size in sizes:
            results.append(benchmark_workload(
                kind, size, seed=seed, warmups=warmups,
                repetitions=repetitions, cutoff_seconds=cutoff_seconds,
            ))
    return {
        "report_version": 1,
        "synthetic_only": True,
        "environment": {
            "python_version": sys.version,
            "platform": platform.platform(),
            "processor": platform.processor() or None,
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "git_commit": os.environ.get("GITHUB_SHA"),
            "timer": "time.perf_counter_ns",
            "warmups": warmups,
            "measured_repetitions": repetitions,
            "cutoff_seconds": cutoff_seconds,
            "p95_convention": "nearest-rank: sorted[ceil(0.95*n)-1]",
        },
        "results": results,
        "limitations": [
            "Results characterize only this software revision, environment and synthetic workload.",
            "Workload generator seed is recorded metadata; its deterministic index mapping is not randomized by seed.",
            "Scaling workloads have no independent ground-truth labels; no precision, recall or F1 is inferred from their detector output.",
            "The cutoff is checked after each operation sample; a single synchronous sample cannot be interrupted mid-call.",
            "Temporary database setup is excluded from persistence timings; fresh database creation is performed for each persistence sample.",
            "SHA-256 digests do not establish authenticity, authorization or provenance.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="100,500,1000,2000")
    parser.add_argument("--kinds", default=",".join(WORKLOAD_KINDS))
    parser.add_argument("--seed", type=int, default=WORKLOAD_SEED)
    parser.add_argument("--warmups", type=int, default=2)
    parser.add_argument("--repetitions", type=int, default=7)
    parser.add_argument("--cutoff-seconds", type=float, default=30.0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        sizes = tuple(int(item) for item in args.sizes.split(","))
        kinds = tuple(item.strip() for item in args.kinds.split(",") if item.strip())
        report = run_benchmark(
            sizes, kinds, seed=args.seed, warmups=args.warmups,
            repetitions=args.repetitions, cutoff_seconds=args.cutoff_seconds,
        )
        serialized = json.dumps(report, sort_keys=True, indent=2, allow_nan=False)
        if args.output is not None:
            args.output.write_text(serialized + "\n", encoding="utf-8")
        print(serialized)
    except (ValueError, RuntimeError, OSError) as error:
        print(f"Benchmark failed: {type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
