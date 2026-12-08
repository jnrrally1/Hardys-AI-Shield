"""Analyze saved Stage 7.5.3/7.5.4 JSON benchmark reports without rerunning them."""

from __future__ import annotations

import argparse
import json
import math
import statistics
from pathlib import Path
from typing import Any

ANALYSIS_VERSION = 1
MAX_REPORT_BYTES = 50_000_000
REQUIRED_ENVIRONMENT_FIELDS = (
    "python_version", "python_implementation", "platform",
    "system", "processor", "cpu_count", "git_commit",
)


class BenchmarkReportError(ValueError):
    """A benchmark report is malformed, incomplete or not from the expected runner."""


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise BenchmarkReportError("Benchmark JSON contains a duplicate object key")
        result[key] = value
    return result


def load_benchmark_report(path: str | Path, expected_kind: str) -> dict[str, Any]:
    """Load a bounded local JSON report; this function performs no network or DB access."""
    candidate = Path(path).expanduser()
    try:
        if candidate.is_symlink() or not candidate.is_file():
            raise BenchmarkReportError("Benchmark report must be a regular local file")
        if candidate.stat().st_size > MAX_REPORT_BYTES:
            raise BenchmarkReportError("Benchmark report exceeds the supported file-size limit")
        with candidate.open("r", encoding="utf-8") as handle:
            report = json.load(handle, object_pairs_hook=_unique_pairs)
    except BenchmarkReportError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise BenchmarkReportError("Benchmark report could not be safely read") from None
    _validate_report(report, expected_kind)
    return report


def _validate_report(report: Any, expected_kind: str) -> None:
    if not isinstance(report, dict):
        raise BenchmarkReportError("Benchmark report root must be an object")
    expected_name = {
        "detector": "detector-only",
        "evidence": "evidence-pipeline",
    }[expected_kind]
    if report.get("report_version") != 1 or report.get("benchmark") != expected_name:
        raise BenchmarkReportError("Benchmark report version or type is unsupported")
    if report.get("synthetic_only") is not True:
        raise BenchmarkReportError("Only explicitly synthetic benchmark reports are accepted")
    environment = report.get("environment")
    if not isinstance(environment, dict) or any(
        field not in environment for field in REQUIRED_ENVIRONMENT_FIELDS
    ):
        raise BenchmarkReportError("Benchmark environment metadata is incomplete")
    records = report.get("records")
    if not isinstance(records, list) or not records:
        raise BenchmarkReportError("Benchmark report contains no operation records")
    for record in records:
        if not isinstance(record, dict):
            raise BenchmarkReportError("Benchmark operation record is malformed")
        if (not isinstance(record.get("workload_kind"), str)
                or type(record.get("event_count")) is not int
                or record["event_count"] < 1
                or not isinstance(record.get("operation"), str)):
            raise BenchmarkReportError("Benchmark operation identity is incomplete")
        status = record.get("status")
        if status == "not_measured_cutoff":
            if "median_ns" in record or "raw_samples_ns" in record:
                raise BenchmarkReportError("Skipped benchmark record must not contain timing values")
            continue
        if status not in {"measured", "cutoff_exceeded"}:
            raise BenchmarkReportError("Benchmark record has an unknown measurement status")
        samples = record.get("raw_samples_ns")
        if (record.get("correctness") != "passed"
                or not isinstance(samples, list) or not samples
                or any(type(sample) is not int or sample < 0 for sample in samples)):
            raise BenchmarkReportError("Measured record lacks valid raw samples or correctness status")
        for field in ("median_ns", "minimum_ns", "maximum_ns", "p95_ns"):
            if type(record.get(field)) is not int or record[field] < 0:
                raise BenchmarkReportError("Measured record has invalid summary statistics")
        if record["minimum_ns"] != min(samples) or record["maximum_ns"] != max(samples):
            raise BenchmarkReportError("Reported min/max do not match raw samples")
        if record["median_ns"] != int(statistics.median(samples)):
            raise BenchmarkReportError("Reported median does not match raw samples")
        if record["p95_ns"] < record["minimum_ns"] or record["p95_ns"] > record["maximum_ns"]:
            raise BenchmarkReportError("Reported p95 is outside the observed sample range")


def _environment_comparison(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    differences = {
        field: {"detector": left.get(field), "evidence": right.get(field)}
        for field in REQUIRED_ENVIRONMENT_FIELDS
        if left.get(field) != right.get(field)
    }
    complete = all(
        left.get(field) not in (None, "", "unknown")
        and right.get(field) not in (None, "", "unknown")
        for field in REQUIRED_ENVIRONMENT_FIELDS
    )
    return {
        "directly_comparable": complete and not differences,
        "compared_fields": list(REQUIRED_ENVIRONMENT_FIELDS),
        "differences": differences,
        "note": (
            "Direct comparison is permitted only when all recorded environment and commit fields match."
            if complete and not differences else
            "Treat reports separately; environment or revision metadata differs or is incomplete."
        ),
    }


def _summaries(report: dict[str, Any], report_name: str) -> list[dict[str, Any]]:
    rows = []
    for item in report["records"]:
        status = item["status"]
        row = {
            "report": report_name,
            "workload_kind": item["workload_kind"],
            "event_count": item["event_count"],
            "operation": item["operation"],
            "status": status,
            "correctness": item.get("correctness"),
        }
        if status != "not_measured_cutoff":
            median = item["median_ns"]
            row.update({
                "median_ns": median,
                "minimum_ns": item["minimum_ns"],
                "maximum_ns": item["maximum_ns"],
                "p95_ns": item["p95_ns"],
                "raw_samples_ns": item["raw_samples_ns"],
                "input_events_per_second": (
                    round(item["event_count"] * 1_000_000_000 / median, 3)
                    if median > 0 else None
                ),
                "throughput_basis": "input events processed per measured operation",
                "max_to_min_sample_ratio": (
                    round(item["maximum_ns"] / item["minimum_ns"], 3)
                    if item["minimum_ns"] > 0 else None
                ),
            })
        else:
            row["reason"] = item.get("reason", "Operation was skipped after a smaller size exceeded cutoff")
        rows.append(row)
    return rows


def _scaling_analysis(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if row["status"] == "not_measured_cutoff":
            continue
        grouped.setdefault(
            (row["report"], row["workload_kind"], row["operation"]), []
        ).append(row)
    results = []
    for (report_name, workload, operation), items in sorted(grouped.items()):
        items.sort(key=lambda row: row["event_count"])
        for smaller, larger in zip(items, items[1:]):
            if smaller["median_ns"] <= 0 or larger["median_ns"] <= 0:
                continue
            input_growth = larger["event_count"] / smaller["event_count"]
            latency_growth = larger["median_ns"] / smaller["median_ns"]
            results.append({
                "report": report_name,
                "workload_kind": workload,
                "operation": operation,
                "from_events": smaller["event_count"],
                "to_events": larger["event_count"],
                "input_growth_factor": round(input_growth, 4),
                "latency_growth_factor": round(latency_growth, 4),
                "latency_growth_per_input_growth": round(latency_growth / input_growth, 4),
                "interpretation": "Observed adjacent-size ratio only; not a complexity proof or capacity forecast.",
            })
    return results


def _within_report_rankings(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for row in rows:
        if row["status"] == "not_measured_cutoff":
            continue
        groups.setdefault(
            (row["report"], row["workload_kind"], row["event_count"]), []
        ).append(row)
    rankings = []
    for (report_name, workload, size), items in sorted(groups.items()):
        ordered = sorted(items, key=lambda row: row["median_ns"], reverse=True)
        rankings.append({
            "report": report_name,
            "workload_kind": workload,
            "event_count": size,
            "operations_slowest_first": [
                {"operation": row["operation"], "median_ns": row["median_ns"]}
                for row in ordered
            ],
            "note": "Descriptive ranking within this report only; operations have different work semantics.",
        })
    return rankings


def analyze_benchmark_reports(
    detector_report: dict[str, Any],
    evidence_report: dict[str, Any],
) -> dict[str, Any]:
    """Create an evidence-bound comparison; never invent missing timings."""
    _validate_report(detector_report, "detector")
    _validate_report(evidence_report, "evidence")
    comparison = _environment_comparison(
        detector_report["environment"], evidence_report["environment"]
    )
    rows = (
        _summaries(detector_report, "detector")
        + _summaries(evidence_report, "evidence")
    )
    cutoffs = [
        {
            "report": row["report"], "workload_kind": row["workload_kind"],
            "event_count": row["event_count"], "operation": row["operation"],
            "status": row["status"], "reason": row.get("reason"),
        }
        for row in rows if row["status"] in {"cutoff_exceeded", "not_measured_cutoff"}
    ]
    return {
        "analysis_version": ANALYSIS_VERSION,
        "synthetic_only": True,
        "environment_comparison": comparison,
        "inputs": {
            "detector_git_commit": detector_report["environment"].get("git_commit"),
            "evidence_git_commit": evidence_report["environment"].get("git_commit"),
            "detector_workloads": detector_report.get("workload_kinds"),
            "evidence_workloads": evidence_report.get("workload_kinds"),
        },
        "operation_summaries": rows,
        "adjacent_size_scaling": _scaling_analysis(rows),
        "within_report_latency_rankings": _within_report_rankings(rows),
        "cutoff_and_skipped_operations": cutoffs,
        "optimization_decision": {
            "status": "awaiting_measured_reports",
            "decision": "No optimization is recommended or claimed by this analyzer alone.",
            "required_evidence": [
                "Both runner reports contain valid raw samples and correctness-passed records.",
                "Reports use matching Python/platform/processor/CPU and git commit before cross-run comparisons.",
                "A proposed optimization has a reproducible bottleneck and semantic-equivalence tests.",
                "Before/after runs use identical synthetic datasets and equivalent isolated initial database states.",
            ],
        },
        "limitations": [
            "Input-events-per-second is a throughput basis, not a claim about alerts or users served.",
            "Adjacent-size ratios are descriptive observations, not algorithmic complexity proofs.",
            "No timing values are generated, interpolated, extrapolated or substituted for skipped operations.",
            "Cross-report comparison is not declared valid unless all environment and revision fields match.",
            "Synthetic results do not establish production capacity or real-world University of Ghana/iEnabler effectiveness.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector-report", required=True)
    parser.add_argument("--evidence-report", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    detector = load_benchmark_report(args.detector_report, "detector")
    evidence = load_benchmark_report(args.evidence_report, "evidence")
    analysis = analyze_benchmark_reports(detector, evidence)
    rendered = json.dumps(analysis, indent=2, sort_keys=True, ensure_ascii=False)
    output_path = Path(args.output).expanduser()
    if output_path.exists() or output_path.is_symlink():
        parser.error("Output path already exists; choose a new report path")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered + "\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
