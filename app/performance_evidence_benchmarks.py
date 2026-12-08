"""Offline benchmarks for construction, persistence and verification of evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import uuid
from pathlib import Path
from time import perf_counter_ns
from typing import Any, Callable

from app.detection_batches import (
    calculate_batch_digest,
    create_fresh_batch_database,
    get_detection_batch,
    persist_detection_batch,
)
from app.evidence_store import (
    create_fresh_evidence_database,
    get_detection_evidence_set,
    persist_detection_evidence_set,
    verify_detection_evidence_set,
)
from app.evidence_verifier import (
    build_detection_evidence,
    verify_detection_evidence_batch,
)
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.log_parser import normalize_events
from app.performance_workloads import WORKLOAD_KINDS, build_workload

CONFIGURATION = {
    "AUTH-001": {"threshold": 3, "window_seconds": 300},
    "AUTH-002": {"minimum_distinct_accounts": 3, "window_seconds": 300},
    "AUTH-003": {"baseline_version": 1},
    "ACCOUNT-001": {"threshold": 3, "window_seconds": 600},
    "ACCOUNT-002": {"threshold": 3, "window_seconds": 3600},
    "ACCOUNT-003": {"minimum_failures": 3, "window_seconds": 300},
}
DEFAULT_SIZES = (100, 500, 1_000, 2_000)
DEFAULT_WARMUPS = 2
DEFAULT_REPETITIONS = 7
DEFAULT_CUTOFF_SECONDS = 30.0
REPORT_VERSION = 1
BATCH_CREATED_AT = "2026-03-01T09:00:00Z"
OPERATIONS = (
    "evidence_construction",
    "schema_v3_batch_persistence",
    "schema_v4_evidence_persistence",
    "internal_replay_verification",
    "external_v3_batch_comparison",
)


class EvidenceBenchmarkError(RuntimeError):
    """Raised when an evidence pipeline benchmark fails a correctness check."""


def _canonical_digest(value: Any) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _p95(samples: list[int]) -> int:
    ordered = sorted(samples)
    if not ordered:
        raise ValueError("At least one timing sample is required")
    return ordered[max(1, (95 * len(ordered) + 99) // 100) - 1]


def _environment(git_commit: str | None) -> dict[str, Any]:
    return {
        "python_version": sys.version,
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "system": platform.system(),
        "processor": platform.processor() or None,
        "cpu_count": os.cpu_count(),
        "git_commit": git_commit or os.environ.get("GITHUB_SHA") or "unknown",
        "execution_mode": "local-offline-synthetic-temporary-databases",
    }


def _batch_id_for(dataset_digest: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "ug-ienabler-ai-shield:" + dataset_digest))


def _prepare_source_batch(root: Path, events: list[dict[str, Any]],
                          batch_id: str) -> Path:
    path = root / "schema-v3.sqlite"
    create_fresh_batch_database(path)
    # Stage 7.5.4 isolates event-batch persistence cost. Evidence records are
    # persisted independently in schema-v4; the schema-v3 alert projection is
    # intentionally empty rather than fabricating lossy alert metadata.
    persist_detection_batch(
        path, batch_id, events, [], created_at=BATCH_CREATED_AT,
    )
    return path


def _sample_once(
    operation_name: str,
    events: list[dict[str, Any]],
    expected_evidence: list[dict[str, Any]],
    batch_id: str,
) -> tuple[Any, int]:
    """Create a fresh isolated fixture, then time only the named target operation."""
    with tempfile.TemporaryDirectory(prefix="ug-ai-shield-bench-") as directory:
        root = Path(directory)
        if operation_name == "evidence_construction":
            start = perf_counter_ns()
            result = build_detection_evidence(
                events, CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1
            )
            elapsed = perf_counter_ns() - start
            return result, elapsed

        if operation_name == "schema_v3_batch_persistence":
            batch_path = root / "schema-v3.sqlite"
            create_fresh_batch_database(batch_path)
            start = perf_counter_ns()
            result = persist_detection_batch(
                batch_path, batch_id, events, [], created_at=BATCH_CREATED_AT,
            )
            elapsed = perf_counter_ns() - start
            return result, elapsed

        batch_path = _prepare_source_batch(root, events, batch_id)
        evidence_path = root / "schema-v4.sqlite"
        create_fresh_evidence_database(evidence_path)

        if operation_name == "schema_v4_evidence_persistence":
            start = perf_counter_ns()
            result = persist_detection_evidence_set(
                evidence_path, batch_path, batch_id, expected_evidence,
                CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
            )
            elapsed = perf_counter_ns() - start
            return result, elapsed

        persisted = persist_detection_evidence_set(
            evidence_path, batch_path, batch_id, expected_evidence,
            CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1,
        )
        evidence_set_id = persisted["evidence_set_id"]

        if operation_name == "internal_replay_verification":
            start = perf_counter_ns()
            result = verify_detection_evidence_set(
                evidence_path, evidence_set_id
            )
            elapsed = perf_counter_ns() - start
            if result.get("replay_status") != "matched":
                raise EvidenceBenchmarkError("Internal evidence replay did not match")
            return result, elapsed

        if operation_name == "external_v3_batch_comparison":
            envelope = get_detection_evidence_set(evidence_path, evidence_set_id)
            expected_events = normalize_events(envelope["event_snapshot"]["events"])
            expected_digest = envelope["batch_binding"]["event_digest"]
            start = perf_counter_ns()
            source = get_detection_batch(batch_path, batch_id)
            source_events = normalize_events(source["events"])
            actual_digest = calculate_batch_digest(batch_id, source_events)
            matched = (
                source["event_digest"] == expected_digest
                and actual_digest == expected_digest
                and source_events == expected_events
            )
            elapsed = perf_counter_ns() - start
            result = {
                "comparison": "matched" if matched else "mismatch",
                "event_count": len(source_events),
                "batch_digest": actual_digest,
            }
            if not matched:
                raise EvidenceBenchmarkError("External schema-v3 batch comparison failed")
            return result, elapsed

        raise ValueError("Unsupported evidence benchmark operation")


def _measure_operation(
    operation_name: str,
    events: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    batch_id: str,
    *,
    warmups: int,
    repetitions: int,
    cutoff_seconds: float,
) -> dict[str, Any]:
    expected_result, _ = _sample_once(
        operation_name, events, evidence, batch_id
    )
    expected_digest = _canonical_digest(expected_result)

    for _ in range(warmups):
        result, _ = _sample_once(operation_name, events, evidence, batch_id)
        if _canonical_digest(result) != expected_digest:
            raise EvidenceBenchmarkError(
                f"{operation_name} warm-up output is not repeatable"
            )

    samples: list[int] = []
    cutoff_exceeded = False
    for _ in range(repetitions):
        result, elapsed = _sample_once(
            operation_name, events, evidence, batch_id
        )
        if _canonical_digest(result) != expected_digest:
            raise EvidenceBenchmarkError(
                f"{operation_name} measured output is not repeatable"
            )
        samples.append(elapsed)
        if elapsed / 1_000_000_000 > cutoff_seconds:
            cutoff_exceeded = True
            break

    return {
        "status": "cutoff_exceeded" if cutoff_exceeded else "measured",
        "correctness": "passed",
        "warmups": warmups,
        "requested_repetitions": repetitions,
        "completed_repetitions": len(samples),
        "raw_samples_ns": samples,
        "median_ns": int(statistics.median(samples)),
        "minimum_ns": min(samples),
        "maximum_ns": max(samples),
        "p95_ns": _p95(samples),
        "p95_method": "nearest-rank; rank=ceil(0.95*n)",
        "cutoff_seconds": cutoff_seconds,
        "result_sha256": expected_digest,
        "setup_and_database_creation_timed": False,
        "fresh_temporary_database_per_sample": operation_name in {
            "schema_v3_batch_persistence",
            "schema_v4_evidence_persistence",
            "internal_replay_verification",
            "external_v3_batch_comparison",
        },
    }


def run_evidence_pipeline_benchmarks(
    *,
    workload_kinds: tuple[str, ...] = WORKLOAD_KINDS,
    sizes: tuple[int, ...] = DEFAULT_SIZES,
    warmups: int = DEFAULT_WARMUPS,
    repetitions: int = DEFAULT_REPETITIONS,
    cutoff_seconds: float = DEFAULT_CUTOFF_SECONDS,
    git_commit: str | None = None,
) -> dict[str, Any]:
    """Benchmark evidence build, v3/v4 persistence, replay and external comparison."""
    if not workload_kinds or any(kind not in WORKLOAD_KINDS for kind in workload_kinds):
        raise ValueError("workload_kinds must contain supported workload names")
    if not sizes or any(type(size) is not int or not 1 <= size <= 20_000 for size in sizes):
        raise ValueError("sizes must contain integers between 1 and 20000")
    if tuple(sorted(set(sizes))) != sizes:
        raise ValueError("sizes must be unique and ascending")
    if type(warmups) is not int or warmups < 2:
        raise ValueError("warmups must be an integer of at least 2")
    if type(repetitions) is not int or repetitions < 7:
        raise ValueError("repetitions must be an integer of at least 7")
    if (isinstance(cutoff_seconds, bool)
            or not isinstance(cutoff_seconds, (int, float))
            or not math.isfinite(cutoff_seconds) or cutoff_seconds <= 0):
        raise ValueError("cutoff_seconds must be a finite positive number")

    records: list[dict[str, Any]] = []
    for kind in workload_kinds:
        stopped: set[str] = set()
        for size in sizes:
            workload = build_workload(kind, size)
            events = workload["events"]
            evidence = build_detection_evidence(
                events, CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1
            )
            replay = verify_detection_evidence_batch(
                events, evidence, CONFIGURATION, FICTIONAL_LOGIN_BASELINES_V1
            )
            if replay.get("replay_status") != "matched":
                raise EvidenceBenchmarkError(
                    f"Evidence preflight replay failed for {kind}/{size}"
                )
            batch_id = _batch_id_for(workload["manifest"]["dataset_sha256"])
            for operation_name in OPERATIONS:
                common = {
                    "workload_kind": kind,
                    "event_count": size,
                    "workload_manifest": workload["manifest"],
                    "operation": operation_name,
                    "evidence_record_count": len(evidence),
                    "evidence_replay_preflight": "matched",
                }
                if operation_name in stopped:
                    records.append({
                        **common,
                        "status": "not_measured_cutoff",
                        "correctness": "not_run",
                        "reason": "A smaller size exceeded this operation's cutoff",
                    })
                    continue
                measurement = _measure_operation(
                    operation_name, events, evidence, batch_id,
                    warmups=warmups, repetitions=repetitions,
                    cutoff_seconds=float(cutoff_seconds),
                )
                records.append({**common, **measurement})
                if measurement["status"] == "cutoff_exceeded":
                    stopped.add(operation_name)

    return {
        "report_version": REPORT_VERSION,
        "benchmark": "evidence-pipeline",
        "synthetic_only": True,
        "environment": _environment(git_commit),
        "protocol": {
            "warmups": warmups,
            "measured_repetitions": repetitions,
            "cutoff_seconds": float(cutoff_seconds),
            "timing_clock": "time.perf_counter_ns",
            "setup_and_database_creation_timed": False,
            "fresh_database_per_persistence_or_verification_sample": True,
            "database_paths": "new per-sample TemporaryDirectory only",
            "default_dashboard_database_access": False,
            "network_access": False,
        },
        "configuration": CONFIGURATION,
        "baseline": "FICTIONAL_LOGIN_BASELINES_V1",
        "sizes": list(sizes),
        "workload_kinds": list(workload_kinds),
        "operations": list(OPERATIONS),
        "records": records,
        "interpretation_limits": [
            "All inputs are parser-approved fictional synthetic events.",
            "Schema-v3 persistence measures event-batch persistence with an empty alert projection; schema-v4 evidence records are persisted and measured separately.",
            "Evidence construction and replay are independently checked against the explicit frozen configuration and fictional baseline.",
            "External v3 comparison measures source batch retrieval, canonical digest recomputation and exact event snapshot comparison; it excludes evidence replay, which is measured separately.",
            "Temporary database creation and fixture preparation are excluded from timed intervals.",
            "The cutoff is checked after a synchronous sample returns and cannot interrupt a running operation.",
            "Results are environment- and revision-specific; they are not production capacity claims.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workloads", nargs="+", choices=WORKLOAD_KINDS,
                        default=list(WORKLOAD_KINDS))
    parser.add_argument("--sizes", nargs="+", type=int, default=list(DEFAULT_SIZES))
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument("--repetitions", type=int, default=DEFAULT_REPETITIONS)
    parser.add_argument("--cutoff-seconds", type=float, default=DEFAULT_CUTOFF_SECONDS)
    parser.add_argument("--git-commit", default=None)
    parser.add_argument("--output", default=None)
    args = parser.parse_args(argv)

    report = run_evidence_pipeline_benchmarks(
        workload_kinds=tuple(args.workloads), sizes=tuple(args.sizes),
        warmups=args.warmups, repetitions=args.repetitions,
        cutoff_seconds=args.cutoff_seconds, git_commit=args.git_commit,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered + "\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
