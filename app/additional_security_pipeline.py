"""Pure orchestration facade for the existing synthetic additional-rule pipeline."""
from __future__ import annotations

from typing import Any

from app.additional_alert_triage import (
    AdditionalAlertTriageError, build_additional_triage_rows,
)
from app.additional_rules_integration import (
    AdditionalRuleIntegrationError, detect_additional_rules,
)
from app.alert_overlap_control import AlertOverlapError, aggregate_overlapping_alerts
from app.cross_contract_correlation import (
    CrossContractCorrelationError, correlate_cross_contract_events,
)

SUPPORTED_CONTRACTS = ("v1", "v2", "v3", "v4")
PIPELINE_CONTRACT = "additional-security-pipeline-v1"
PIPELINE_STAGE_ORDER = ("detect", "dedupe_overlap", "correlate", "triage")


class AdditionalSecurityPipelineError(ValueError):
    """Invalid orchestration input or rejected downstream stage result."""


def run_additional_security_pipeline(
    events_by_contract: Any, *, v2_baseline: Any = None,
    overlap_window_seconds: int = 300,
    correlation_window_seconds: int = 900,
    auth_failure_window_seconds: int = 600,
) -> dict[str, Any]:
    """Run detection, overlap suppression, cross-contract correlation and triage.

    Inputs are synthetic event batches keyed by their existing v1-v4 contract.
    A v2 batch requires its existing explicit fictional baseline. The facade
    never persists events or alerts and does not change any versioned contract.
    """
    if not isinstance(events_by_contract, dict):
        raise AdditionalSecurityPipelineError("Contract batches must be supplied as an object")
    unknown = set(events_by_contract) - set(SUPPORTED_CONTRACTS)
    if unknown:
        raise AdditionalSecurityPipelineError("Unsupported event contract family")

    batches: dict[str, list[dict[str, Any]]] = {}
    for version, batch in events_by_contract.items():
        if not isinstance(batch, (list, tuple)):
            raise AdditionalSecurityPipelineError("Each contract batch must be a list or tuple")
        batches[version] = list(batch)

    has_v2_events = bool(batches.get("v2"))
    if has_v2_events and v2_baseline is None:
        raise AdditionalSecurityPipelineError("A v2 batch requires its explicit fictional baseline")
    if not has_v2_events and v2_baseline is not None:
        raise AdditionalSecurityPipelineError("A v2 baseline is only valid with a non-empty v2 batch")

    alerts_by_contract: dict[str, list[dict[str, Any]]] = {}
    envelopes: list[dict[str, Any]] = []
    try:
        # Stage 1: use the established contract-specific dispatchers unchanged.
        for version in SUPPORTED_CONTRACTS:
            batch = batches.get(version, [])
            if not batch:
                continue
            baseline = v2_baseline if version == "v2" else None
            alerts = detect_additional_rules(version, batch, baseline=baseline)
            alerts_by_contract[version] = alerts
            envelopes.extend(
                {"contract_version": version, "alert": alert} for alert in alerts
            )

        # Stage 2: deduplicate exact repeats and group bounded alert overlap.
        overlap_result = (
            aggregate_overlapping_alerts(
                envelopes, correlation_window_seconds=overlap_window_seconds
            )
            if envelopes else None
        )

        # Stage 3: independently revalidate and correlate the original event batches.
        has_events = any(batches.values())
        correlated_incidents = (
            correlate_cross_contract_events(
                batches,
                correlation_window_seconds=correlation_window_seconds,
                auth_failure_window_seconds=auth_failure_window_seconds,
            )
            if has_events else []
        )

        # Keep original detector outputs, but triage only the unique alert payloads
        # retained by the overlap stage.
        all_alerts = [
            alert
            for version in SUPPORTED_CONTRACTS
            for alert in alerts_by_contract.get(version, [])
        ]
        deduplicated_alerts = [
            entry["alert"]
            for incident in (overlap_result["incidents"] if overlap_result else [])
            for entry in incident["alerts"]
        ]

        # Stage 4: build display-safe rows from deduplicated alerts only.
        triage_rows = build_additional_triage_rows(deduplicated_alerts)
    except (AdditionalRuleIntegrationError, AlertOverlapError,
            CrossContractCorrelationError, AdditionalAlertTriageError,
            TypeError, ValueError) as error:
        raise AdditionalSecurityPipelineError(str(error)) from None

    return {
        "status": "complete",
        "contract": PIPELINE_CONTRACT,
        "stage_order": list(PIPELINE_STAGE_ORDER),
        "advisory_only": True,
        "alerts_by_contract": alerts_by_contract,
        "alerts": all_alerts,
        "deduplicated_alerts": deduplicated_alerts,
        "overlap_result": overlap_result,
        "correlated_incidents": correlated_incidents,
        "triage_rows": triage_rows,
        "counts": {
            "detected_alerts": len(all_alerts),
            "overlap_incidents": overlap_result["incident_count"] if overlap_result else 0,
            "correlated_incidents": len(correlated_incidents),
            "triage_rows": len(triage_rows),
        },
        "limitations": [
            "Only already validated synthetic v1-v4 event batches are accepted.",
            "Correlation incidents and overlap incidents are separate advisory views; they are not merged into a new event or evidence contract.",
            "No evidence is written to SQLite and no network or live-system action is performed.",
            "Alerts do not block, lock, suspend or modify users or accounts.",
        ],
    }

