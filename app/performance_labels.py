"""Frozen ground-truth labels for offline performance correctness checks.

Labels are authored in the existing scenario catalogue, not inferred from detector
outputs. This module packages them for repeatable evaluation and benchmark reports.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from typing import Any

from app.evaluation_scenarios import RULE_IDS, VALID_SCENARIOS

CATALOGUE_VERSION = 1
CANONICALIZATION = "performance-labelled-catalogue-json-v1"


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def build_labelled_catalogue() -> dict[str, Any]:
    """Return a detached catalogue with independent expected alert identities.

    Each scenario's expected_alerts is the frozen ground truth maintained by the
    evaluation authors. Detector output is never consulted to construct labels.
    """
    scenarios = deepcopy(list(VALID_SCENARIOS))
    expected_alert_count = sum(
        len(alerts)
        for scenario in scenarios
        for alerts in scenario["expected_alerts"].values()
    )
    per_rule = {}
    for rule_id in RULE_IDS:
        positive = sum(bool(scenario["expected_alerts"][rule_id]) for scenario in scenarios)
        per_rule[rule_id] = {
            "positive_scenarios": positive,
            "negative_scenarios": len(scenarios) - positive,
            "expected_alerts": sum(
                len(scenario["expected_alerts"][rule_id]) for scenario in scenarios
            ),
        }

    payload = {
        "catalogue_version": CATALOGUE_VERSION,
        "canonicalization": CANONICALIZATION,
        "scenario_count": len(scenarios),
        "expected_alert_count": expected_alert_count,
        "rule_ids": list(RULE_IDS),
        "per_rule": per_rule,
        "scenarios": scenarios,
    }
    digest = hashlib.sha256(_canonical_bytes(payload)).hexdigest()
    return {
        "catalogue_version": CATALOGUE_VERSION,
        "canonicalization": CANONICALIZATION,
        "scenario_count": len(scenarios),
        "expected_alert_count": expected_alert_count,
        "rule_ids": list(RULE_IDS),
        "per_rule": per_rule,
        "catalogue_sha256": digest,
        "synthetic_only": True,
        "scenarios": scenarios,
    }


def evaluate_labelled_catalogue() -> dict[str, Any]:
    """Evaluate the frozen catalogue and return its manifest plus metrics."""
    from app.evaluation import run_evaluation

    catalogue = build_labelled_catalogue()
    report = run_evaluation()
    return {
        "catalogue": {
            key: catalogue[key]
            for key in (
                "catalogue_version", "canonicalization", "scenario_count",
                "expected_alert_count", "rule_ids", "per_rule",
                "catalogue_sha256", "synthetic_only",
            )
        },
        "evaluation": report,
    }
