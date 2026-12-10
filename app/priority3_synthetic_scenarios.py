"""Fixed-label, all-rule synthetic evaluation corpus for Priority 3.

Each case has an independently authored expected_rule_ids label. Labels are
not derived from detector output. The combined dispatcher is run over every
scenario so cross-rule false positives are counted.
"""
from datetime import datetime, timedelta, timezone
from typing import Any

from app.priority3_dispatch import detect_all_priority3_rules

BASE = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
RULE_IDS = tuple(
    [f"INFRA-{i:03d}" for i in range(1, 6)]
    + [f"AVAIL-{i:03d}" for i in range(1, 6)]
    + [f"INTEGRITY-{i:03d}" for i in range(1, 6)]
    + [f"MON-{i:03d}" for i in range(1, 6)]
)


def _stamp(seconds: int) -> str:
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _case(rule_id: str, positive: bool, events: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "scenario_id": f"{rule_id.lower().replace('-', '_')}_{'positive' if positive else 'negative'}",
        "events": events,
        "expected_rule_ids": [rule_id] if positive else [],
    }


def _events_for(rule_id: str, positive: bool) -> list[dict[str, Any]]:
    """Build one isolated scenario; fixture conditions are authored explicitly."""
    rows: list[dict[str, Any]] = []
    next_id = 1

    def add(kind: str, seconds: int, **fields: Any) -> None:
        nonlocal next_id
        rows.append({
            "event_id": f"SIM-{next_id:032x}-0001",
            "event_version": 4,
            "event_type": kind,
            "simulated_source_id": "sim_src_01",
            "timestamp": _stamp(seconds),
            "simulated": True,
            **fields,
        })
        next_id += 1

    service = "SIMSERVICE-service01"
    dependency = "SIMDEP-dependency01"
    telemetry = "SIMTEL-source001"

    if rule_id == "INFRA-001":
        add("service_heartbeat_expected", 0, service_ref=service, expected_at=_stamp(0), grace_seconds=60)
        if not positive:
            add("service_heartbeat_observed", 60, service_ref=service, health_state="healthy")
    elif rule_id == "INFRA-002":
        for t in (0, 150, 300) if positive else (0, 150):
            add("service_health_observed", t, service_ref=service, health_state="unhealthy", failure_code="probe_failed")
    elif rule_id == "INFRA-003":
        for t, value in ((0, 91), (300, 95)) if positive else ((0, 89), (300, 95)):
            add("resource_pressure_observed", t, service_ref=service, resource_kind="cpu", utilization_percent=value)
    elif rule_id == "INFRA-004":
        for t in ((0, 200, 400, 600) if positive else (0, 200, 400)):
            add("service_restart_observed", t, service_ref=service, restart_reason="unexpected")
    elif rule_id == "INFRA-005":
        add("dependency_health_observed", 0, service_ref=service, dependency_ref=dependency,
            service_state="healthy", dependency_state="unavailable" if positive else "healthy")
    elif rule_id == "AVAIL-001":
        times = (0, 60, 120, 180, 300) if positive else (0, 60, 120, 180)
        for t in times:
            add("service_latency_observed", t, service_ref=service, latency_ms=2500)
    elif rule_id == "AVAIL-002":
        add("request_outcome_observed", 0, service_ref=service, total_requests=100,
            failed_requests=25 if positive else 19)
    elif rule_id == "AVAIL-003":
        for t, depth in ((0, 1200), (300, 1300)) if positive else ((0, 1000), (300, 1300)):
            add("queue_depth_observed", t, service_ref=service,
                queue_ref="SIMQUEUE-queue0001", queue_depth=depth)
    elif rule_id == "AVAIL-004":
        for t, value in ((0, 90), (180, 95)) if positive else ((0, 89), (180, 95)):
            add("capacity_observed", t, service_ref=service, utilization_percent=value)
    elif rule_id == "AVAIL-005":
        services = ("SIMSERVICE-service01", "SIMSERVICE-service02", "SIMSERVICE-service03") if positive else ("SIMSERVICE-service01", "SIMSERVICE-service02")
        for index, svc in enumerate(services):
            add("service_availability_observed", index * 150, service_ref=svc,
                dependency_ref=dependency, availability_state="unavailable")
    elif rule_id == "INTEGRITY-001":
        add("artifact_digest_observed", 0, artifact_ref="SIMART-artifact01",
            observed_sha256="a" * 64, expected_sha256=("b" if positive else "a") * 64)
    elif rule_id == "INTEGRITY-002":
        add("configuration_profile_observed", 0, artifact_ref="SIMART-artifact01",
            baseline_ref="SIMBASE-baseline01", observed_profile="profile_a",
            expected_profile="baseline_a" if positive else "profile_a")
    elif rule_id == "INTEGRITY-003":
        add("audit_sequence_observed", 0, stream_ref="SIMSTREAM-stream01", sequence_number=1)
        add("audit_sequence_observed", 1, stream_ref="SIMSTREAM-stream01",
            sequence_number=3 if positive else 2)
    elif rule_id == "INTEGRITY-004":
        add("evidence_digest_link_observed", 0, evidence_ref="SIMEVID-evidence01",
            observed_previous_digest="a" * 64, expected_previous_digest=("b" if positive else "a") * 64)
    elif rule_id == "INTEGRITY-005":
        add("policy_revision_observed", 0, policy_ref="SIMPOL-policy001",
            observed_revision="revision_3" if positive else "revision_2",
            permitted_revisions=["revision_1", "revision_2"])
    elif rule_id == "MON-001":
        add("telemetry_observation_expected", 0, telemetry_source_ref=telemetry,
            expected_at=_stamp(0), grace_seconds=60)
        if not positive:
            add("telemetry_clock_observed", 60, telemetry_source_ref=telemetry,
                source_timestamp=_stamp(60), reference_timestamp=_stamp(60))
    elif rule_id == "MON-002":
        add("telemetry_clock_observed", 0, telemetry_source_ref=telemetry,
            source_timestamp=_stamp(121 if positive else 120), reference_timestamp=_stamp(0))
    elif rule_id == "MON-003":
        add("telemetry_ingestion_observed", 301 if positive else 300,
            telemetry_source_ref=telemetry, observed_at=_stamp(0),
            ingested_at=_stamp(301 if positive else 300))
    elif rule_id == "MON-004":
        for t in ((0, 200, 400, 600) if positive else (0, 200, 400)):
            add("telemetry_source_state_observed", t, telemetry_source_ref=telemetry, source_state="reset")
    elif rule_id == "MON-005":
        count = 20 if positive else 19
        for index in range(count):
            add("monitoring_alert_observed", index * 10, alert_fingerprint="SIMALERT-fingerprint01")
    else:
        raise ValueError(f"Unknown Priority 3 rule: {rule_id}")
    return rows


def build_priority3_scenarios() -> list[dict[str, Any]]:
    """Return 40 fixed-label cases: one positive and one negative per rule."""
    scenarios = []
    for rule_id in RULE_IDS:
        scenarios.append(_case(rule_id, True, _events_for(rule_id, True)))
        scenarios.append(_case(rule_id, False, _events_for(rule_id, False)))
    return scenarios


def evaluate_priority3_scenarios(
    scenarios: list[dict[str, Any]] | None = None,
    required_rule_ids: tuple[str, ...] = RULE_IDS,
) -> dict[str, Any]:
    """Evaluate the full dispatch across scenarios; count cross-rule false positives."""
    cases = build_priority3_scenarios() if scenarios is None else scenarios
    if not isinstance(cases, list) or not cases:
        raise ValueError("A non-empty scenario list is required")
    required = tuple(required_rule_ids)
    if not required or len(required) != len(set(required)) or any(r not in RULE_IDS for r in required):
        raise ValueError("Required rule IDs must be unique known Priority 3 rules")
    ids = [case.get("scenario_id") for case in cases if isinstance(case, dict)]
    if len(ids) != len(cases) or any(not isinstance(x, str) or not x for x in ids) or len(ids) != len(set(ids)):
        raise ValueError("Scenario IDs must be non-empty and unique")

    metrics = {r: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "positive_scenarios": 0, "negative_scenarios": 0}
               for r in required}
    results = []
    coverage = {r: {"positive": 0, "negative": 0} for r in required}
    replay_mismatches = []
    for case in cases:
        if set(case) != {"scenario_id", "events", "expected_rule_ids"}:
            raise ValueError("Scenario fields do not match the evaluation schema")
        expected = case["expected_rule_ids"]
        if not isinstance(expected, list) or len(expected) != len(set(expected)) or any(r not in required for r in expected):
            raise ValueError("Scenario expected_rule_ids contains duplicates or unknown labels")
        events = case["events"]
        alerts = detect_all_priority3_rules(events)
        observed = sorted({alert["rule_id"] for alert in alerts})
        replay = detect_all_priority3_rules(list(reversed(events)))
        replay_ids = sorted({alert["rule_id"] for alert in replay})
        if replay_ids != observed:
            replay_mismatches.append(case["scenario_id"])
        expected_sorted = sorted(expected)
        for rule_id in required:
            positive = rule_id in expected
            coverage[rule_id]["positive" if positive else "negative"] += 1
            m = metrics[rule_id]
            if positive:
                m["positive_scenarios"] += 1
            else:
                m["negative_scenarios"] += 1
            actual = rule_id in observed
            if positive and actual:
                m["tp"] += 1
            elif positive:
                m["fn"] += 1
            elif actual:
                m["fp"] += 1
            else:
                m["tn"] += 1
        results.append({
            "scenario_id": case["scenario_id"],
            "expected_rule_ids": expected_sorted,
            "observed_rule_ids": observed,
            "passed": expected_sorted == observed,
        })

    coverage_gaps = [r for r in required if not coverage[r]["positive"] or not coverage[r]["negative"]]
    per_rule = {}
    for r, m in metrics.items():
        tp, fp, tn, fn = (m[k] for k in ("tp", "fp", "tn", "fn"))
        per_rule[r] = {
            **m,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else None,
        }
    return {
        "status": "complete" if not coverage_gaps and not replay_mismatches and all(x["passed"] for x in results) else "incomplete",
        "scenario_count": len(cases),
        "required_rule_ids": list(required),
        "coverage_gaps": coverage_gaps,
        "replay_mismatches": replay_mismatches,
        "cross_rule_false_positive_scenarios": [x["scenario_id"] for x in results
            if any(r not in x["expected_rule_ids"] for r in x["observed_rule_ids"])],
        "per_rule": per_rule,
        "scenario_results": results,
        "limitations": [
            "These are fixed synthetic functional scenarios, not representative production telemetry.",
            "Scenario metrics do not establish real-world detection accuracy, operational readiness, or service-level objectives.",
            "Replay reorders the same synthetic events and checks deterministic rule-ID output; it is not cryptographic provenance or an independent trusted source.",
            "All findings are advisory; no automatic blocking or remediation occurs.",
        ],
    }
