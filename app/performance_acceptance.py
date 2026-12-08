"""Final acceptance gate for saved Stage 7.5.3/7.5.4 benchmark reports."""
from __future__ import annotations
import argparse, json
from pathlib import Path
from typing import Any
from app.performance_analysis import analyze_benchmark_reports, load_benchmark_report
from app.performance_benchmarks import RULE_IDS
from app.performance_evidence_benchmarks import OPERATIONS as EVIDENCE_OPERATIONS
from app.performance_workloads import WORKLOAD_KINDS

EXPECTED_SIZES = (100, 500, 1_000, 2_000)
DETECTOR_OPERATIONS = (*RULE_IDS, "aggregate")

def _coverage(report: dict[str, Any], label: str, operations: tuple[str, ...]) -> list[str]:
    findings = []
    records = {}
    for item in report["records"]:
        key = (item["workload_kind"], item["event_count"], item["operation"])
        if key in records:
            findings.append(f"{label}: duplicate record {key}")
        records[key] = item
    for workload in WORKLOAD_KINDS:
        for operation in operations:
            prior = None
            for size in EXPECTED_SIZES:
                key = (workload, size, operation)
                item = records.get(key)
                if item is None:
                    findings.append(f"{label}: missing required record {key}")
                    prior = None
                    continue
                status = item.get("status")
                if status == "not_measured_cutoff":
                    if prior != "cutoff_exceeded":
                        findings.append(f"{label}: skipped size lacks earlier cutoff {key}")
                    prior = status
                    continue
                if status not in {"measured", "cutoff_exceeded"}:
                    findings.append(f"{label}: unsupported status {key}")
                    prior = status
                    continue
                samples = item.get("raw_samples_ns")
                requested, completed = item.get("requested_repetitions", 0), item.get("completed_repetitions", 0)
                if item.get("correctness") != "passed" or item.get("warmups", 0) < 2:
                    findings.append(f"{label}: correctness/warm-up contract failed {key}")
                if requested < 7 or not isinstance(samples, list) or len(samples) != completed or completed < 1:
                    findings.append(f"{label}: raw sample/repetition contract failed {key}")
                if status == "measured" and completed < requested:
                    findings.append(f"{label}: incomplete measurement without cutoff {key}")
                prior = status
    return findings

def evaluate_stage75_acceptance(detector: dict[str, Any], evidence: dict[str, Any],
                                analysis: dict[str, Any] | None = None) -> dict[str, Any]:
    findings = []
    for label, report in (("detector", detector), ("evidence", evidence)):
        if report.get("workload_kinds") != list(WORKLOAD_KINDS):
            findings.append(f"{label}: missing one or more required workload shapes")
        if report.get("sizes") != list(EXPECTED_SIZES):
            findings.append(f"{label}: required event sizes are missing")
    findings += _coverage(detector, "detector", DETECTOR_OPERATIONS)
    findings += _coverage(evidence, "evidence", EVIDENCE_OPERATIONS)
    labelled = detector.get("labelled_evaluation")
    if (not isinstance(labelled, dict) or labelled.get("passed") is not True
        or labelled.get("scenario_count") != 18
        or type(labelled.get("expected_alert_count")) is not int
        or labelled["expected_alert_count"] < 1
        or not isinstance(labelled.get("catalogue_sha256"), str)
        or len(labelled["catalogue_sha256"]) != 64):
        findings.append("Frozen labelled 18-scenario evaluation is absent or did not pass")
    generated = analyze_benchmark_reports(detector, evidence)
    if analysis is None:
        analysis = generated
    else:
        if analysis.get("analysis_version") != 1 or analysis.get("synthetic_only") is not True:
            findings.append("Analysis report version or synthetic-only declaration is invalid")
        if analysis.get("environment_comparison", {}).get("directly_comparable") is not True:
            findings.append("Detector and evidence reports are not directly comparable")
        inputs = analysis.get("inputs", {})
        if inputs.get("detector_git_commit") != detector["environment"].get("git_commit"):
            findings.append("Analysis report detector revision does not match")
        if inputs.get("evidence_git_commit") != evidence["environment"].get("git_commit"):
            findings.append("Analysis report evidence revision does not match")
        if len(analysis.get("operation_summaries", [])) != len(detector["records"]) + len(evidence["records"]):
            findings.append("Analysis report does not account for every benchmark record")
    return {
        "acceptance_version": 1, "synthetic_only": True,
        "status": "accepted" if not findings else "blocked",
        "accepted": not findings,
        "required_workloads": list(WORKLOAD_KINDS),
        "required_sizes": list(EXPECTED_SIZES),
        "required_detector_operations": list(DETECTOR_OPERATIONS),
        "required_evidence_operations": list(EVIDENCE_OPERATIONS),
        "detector_record_count": len(detector["records"]),
        "evidence_record_count": len(evidence["records"]),
        "analysis": analysis, "findings": findings,
        "limitations": [
            "This gate validates saved synthetic reports; it does not execute benchmark runners.",
            "Skipped sizes require a prior cutoff for the same operation.",
            "Green CI validates code/tests, not local performance measurements.",
            "No production capacity or real-world UG/iEnabler effectiveness is claimed.",
        ],
    }

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector-report", required=True)
    parser.add_argument("--evidence-report", required=True)
    parser.add_argument("--analysis-report")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    detector = load_benchmark_report(args.detector_report, "detector")
    evidence = load_benchmark_report(args.evidence_report, "evidence")
    analysis = None
    if args.analysis_report:
        path = Path(args.analysis_report).expanduser()
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 50_000_000:
            parser.error("Analysis report must be a bounded regular local file")
        try:
            analysis = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            parser.error("Analysis report could not be read")
    result = evaluate_stage75_acceptance(detector, evidence, analysis)
    rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False)
    output = Path(args.output).expanduser()
    if output.exists() or output.is_symlink():
        parser.error("Output path already exists; choose a new path")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered + "\n")
    print(rendered)
    return 0 if result["accepted"] else 2

if __name__ == "__main__":
    raise SystemExit(main())
