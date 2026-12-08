"""Reproducible offline benchmarks for the six fictional detection rules."""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import math
import os
import platform
import statistics
import sys
from time import perf_counter_ns
from typing import Any, Callable

from app.detections import (
    detect_account_lock_after_auth_failures,
    detect_multiple_account_failures,
    detect_repeated_failed_logins,
    detect_repeated_mfa_failures,
    detect_repeated_password_reset_requests,
    detect_unusual_logins,
)
from app.evaluation import run_all_detectors, run_evaluation
from app.login_baselines import FICTIONAL_LOGIN_BASELINES_V1
from app.performance_workloads import WORKLOAD_KINDS, build_workload

RULE_IDS = (
    "AUTH-001", "AUTH-002", "AUTH-003",
    "ACCOUNT-001", "ACCOUNT-002", "ACCOUNT-003",
)
DEFAULT_SIZES = (100, 500, 1_000, 2_000)
DEFAULT_WARMUPS = 2
DEFAULT_REPETITIONS = 7
DEFAULT_CUTOFF_SECONDS = 30.0
REPORT_VERSION = 1


class BenchmarkCorrectnessError(RuntimeError):
    """Raised when a benchmark operation fails a correctness/repeatability check."""


def _canonical_digest(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _percentile_95(samples_ns: list[int]) -> int:
    """Nearest-rank p95, using rank ceil(0.95*n) for the measured sample count."""
    if not samples_ns:
        raise ValueError("At least one sample is required")
    ordered = sorted(samples_ns)
    rank = max(1, (95 * len(ordered) + 99) // 100)
    return ordered[rank - 1]


def _environment(git_commit: str | None) -> dict[str, Any]:
    return {
        "python_version": sys.version,
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "system": platform.system(),
        "processor": platform.processor() or None,
        "cpu_count": os.cpu_count(),
        "git_commit": git_commit or os.environ.get("GITHUB_SHA") or "unknown",
        "execution_mode": "local-offline-synthetic",
    }


def _operations(events: list[dict[str, Any]]) -> dict[str, Callable[[], Any]]:
    return {
        "AUTH-001": lambda: detect_repeated_failed_logins(events),
        "AUTH-002": lambda: detect_multiple_account_failures(events),
        "AUTH-003": lambda: detect_unusual_logins(
            events, deepcopy(FICTIONAL_LOGIN_BASELINES_V1)
        ),
        "ACCOUNT-001": lambda: detect_repeated_mfa_failures(events),
        "ACCOUNT-002": lambda: detect_repeated_password_reset_requests(events),
        "ACCOUNT-003": lambda: detect_account_lock_after_auth_failures(events),
        "aggregate": lambda: run_all_detectors(events),
    }


def _benchmark_operation(
    operation: Callable[[], Any],
    *,
    expected_digest: str,
    warmups: int,
    repetitions: int,
    cutoff_seconds: float,
    clock: Callable[[], int] = perf_counter_ns,
) -> dict[str, Any]:
    """Warm, verify, then time an operation; cutoff is checked after each call."""
    for _ in range(warmups):
        result = operation()
        if _canonical_digest(result) != expected_digest:
            raise BenchmarkCorrectnessError("Warm-up output differs from correctness preflight")

    samples_ns: list[int] = []
    cutoff_exceeded = False
    for _ in range(repetitions):
        start = clock()
        result = operation()
        elapsed = clock() - start
        if _canonical_digest(result) != expected_digest:
            raise BenchmarkCorrectnessError("Measured output differs from correctness preflight")
        samples_ns.append(elapsed)
        if elapsed / 1_000_000_000 > cutoff_seconds:
            cutoff_exceeded = True
            break

    return {
        "status": "cutoff_exceeded" if cutoff_exceeded else "measured",
        "warmups": warmups,
        "requested_repetitions": repetitions,
        "completed_repetitions": len(samples_ns),
        "raw_samples_ns": samples_ns,
        "median_ns": int(statistics.median(samples_ns)),
        "minimum_ns": min(samples_ns),
        "maximum_ns": max(samples_ns),
        "p95_ns": _percentile_95(samples_ns),
        "p95_method": "nearest-rank; rank=ceil(0.95*n)",
        "cutoff_seconds": cutoff_seconds,
        "output_sha256": expected_digest,
    }


def run_detector_benchmarks(
    *,
    workload_kinds: tuple[str, ...] = WORKLOAD_KINDS,
    sizes: tuple[int, ...] = DEFAULT_SIZES,
    warmups: int = DEFAULT_WARMUPS,
    repetitions: int = DEFAULT_REPETITIONS,
    cutoff_seconds: float = DEFAULT_CUTOFF_SECONDS,
    git_commit: str | None = None,
) -> dict[str, Any]:
    """Run deterministic per-rule and aggregate detector benchmarks.

    Generated large workloads have no independently authored per-event alert labels.
    Their correctness gate is parser acceptance, deterministic output, and aggregate
    equivalence to the six separately invoked detectors. Labelled scenario correctness
    is independently checked once through the frozen evaluation catalogue.
    """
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

    labelled = run_evaluation()
    if not labelled["passed"]:
        raise BenchmarkCorrectnessError("Frozen labelled evaluation did not pass")

    records: list[dict[str, Any]] = []
    for kind in workload_kinds:
        stopped_operations: set[str] = set()
        for size in sizes:
            workload = build_workload(kind, size)
            events = workload["events"]
            operations = _operations(events)

            # Aggregate dispatch must equal each individual detector's output before
            # any timing is accepted for this workload.
            individual_outputs = {
                rule_id: operations[rule_id]() for rule_id in RULE_IDS
            }
            aggregate_output = operations["aggregate"]()
            if aggregate_output != individual_outputs:
                raise BenchmarkCorrectnessError(
                    f"Aggregate output differs from individual outputs: {kind}/{size}"
                )

            for operation_name, operation in operations.items():
                common = {
                    "workload_kind": kind,
                    "event_count": size,
                    "workload_manifest": workload["manifest"],
                    "operation": operation_name,
                    "correctness": "passed",
                }
                if operation_name in stopped_operations:
                    records.append({
                        **common, "status": "not_measured_cutoff",
                        "reason": "A smaller size exceeded the operation cutoff",
                    })
                    continue

                expected = _canonical_digest(
                    aggregate_output if operation_name == "aggregate"
                    else individual_outputs[operation_name]
                )
                measurement = _benchmark_operation(
                    operation,
                    expected_digest=expected,
                    warmups=warmups,
                    repetitions=repetitions,
                    cutoff_seconds=float(cutoff_seconds),
                )
                records.append({**common, **measurement})
                if measurement["status"] == "cutoff_exceeded":
                    stopped_operations.add(operation_name)

    return {
        "report_version": REPORT_VERSION,
        "benchmark": "detector-only",
        "synthetic_only": True,
        "labelled_evaluation": {
            "passed": labelled["passed"],
            "scenario_count": labelled["scenario_count"],
            "expected_alert_count": labelled["expected_alert_count"],
            "overall": labelled["overall"],
            "catalogue_sha256": _label_catalogue_digest(),
        },
        "environment": _environment(git_commit),
        "protocol": {
            "warmups": warmups,
            "measured_repetitions": repetitions,
            "cutoff_seconds": float(cutoff_seconds),
            "timing_clock": "time.perf_counter_ns",
            "setup_and_fixture_generation_timed": False,
            "database_or_network_access": False,
        },
        "sizes": list(sizes),
        "workload_kinds": list(workload_kinds),
        "records": records,
        "limitations": [
            "Generated scaling workloads are unlabelled; no precision, recall or F1 is inferred from their detector outputs.",
            "Large-workload correctness checks establish parser acceptance, repeatability and aggregate/individual consistency, not independent alert ground truth.",
            "The cutoff is evaluated after a synchronous sample returns; it cannot interrupt a currently running detector call.",
            "Results describe only this revision, environment and synthetic workload.",
        ],
    }


def _label_catalogue_digest() -> str:
    from app.performance_labels import build_labelled_catalogue

    return build_labelled_catalogue()["catalogue_sha256"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workloads", nargs="+", choices=WORKLOAD_KINDS,
                        default=list(WORKLOAD_KINDS))
    parser.add_argument("--sizes", nargs="+", type=int, default=list(DEFAULT_SIZES))
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument("--repetitions", type=int, default=DEFAULT_REPETITIONS)
    parser.add_argument("--cutoff-seconds", type=float, default=DEFAULT_CUTOFF_SECONDS)
    parser.add_argument("--git-commit", default=None)
    parser.add_argument("--output", default=None,
                        help="Optional JSON report path; no database paths are used")
    args = parser.parse_args(argv)

    report = run_detector_benchmarks(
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
