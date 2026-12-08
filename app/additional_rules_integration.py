"""Additive integration facade for all 62 additional security rules.

The four event contracts remain strictly separate. This facade routes one
homogeneous batch to the correct priority dispatcher and never mutates the
original six-rule parser, schema-v2 store, or dashboard.
"""
from types import MappingProxyType
from typing import Any

from app.additional_cross_rule_evaluation import _dispatch_v1, _dispatch_v2
from app.additional_rule_contract import RULES as PRIORITY1_V1_RULES
from app.additional_v2_contract import RULES as PRIORITY1_V2_RULES
from app.priority2_rule_contract import RULES as PRIORITY2_RULES
from app.priority2_evaluation import detect_all_priority2_rules
from app.priority3_dispatch import detect_all_priority3_rules
from app.priority3_synthetic_scenarios import RULE_IDS as PRIORITY3_RULE_IDS


RULE_CONTRACTS = MappingProxyType({
    **{rule_id: "v1" for rule_id in PRIORITY1_V1_RULES},
    **{rule_id: "v2" for rule_id in PRIORITY1_V2_RULES},
    **{rule_id: "v3" for rule_id in PRIORITY2_RULES},
    **{rule_id: "v4" for rule_id in PRIORITY3_RULE_IDS},
})
RULE_PRIORITIES = MappingProxyType({
    **{rule_id: 1 for rule_id in PRIORITY1_V1_RULES},
    **{rule_id: 1 for rule_id in PRIORITY1_V2_RULES},
    **{rule_id: 2 for rule_id in PRIORITY2_RULES},
    **{rule_id: 3 for rule_id in PRIORITY3_RULE_IDS},
})


class AdditionalRuleIntegrationError(ValueError):
    """Invalid contract selection or integration-dispatch arguments."""


def get_additional_rule_catalogue() -> list[dict[str, Any]]:
    """Return the stable catalogue metadata for all 62 additional rules."""
    return [
        {"rule_id": rule_id, "priority": RULE_PRIORITIES[rule_id],
         "contract_version": RULE_CONTRACTS[rule_id]}
        for rule_id in sorted(RULE_CONTRACTS)
    ]


def detect_additional_rules(
    contract_version: str, events: Any, baseline: Any = None,
) -> list[dict[str, Any]]:
    """Dispatch a homogeneous v1/v2/v3/v4 batch to its priority detector family.

    Priority 1 v2 requires the caller-supplied fictional role/action baseline.
    Baselines are rejected for other versions to prevent accidental ambiguity.
    """
    if contract_version == "v1":
        if baseline is not None:
            raise AdditionalRuleIntegrationError("A v1 batch cannot include a v2 baseline")
        return _dispatch_v1(events)
    if contract_version == "v2":
        if baseline is None:
            raise AdditionalRuleIntegrationError("A v2 batch requires an explicit fictional baseline")
        return _dispatch_v2(events, baseline)
    if contract_version == "v3":
        if baseline is not None:
            raise AdditionalRuleIntegrationError("A v3 batch cannot include a v2 baseline")
        return detect_all_priority2_rules(events)
    if contract_version == "v4":
        if baseline is not None:
            raise AdditionalRuleIntegrationError("A v4 batch cannot include a v2 baseline")
        return detect_all_priority3_rules(events)
    raise AdditionalRuleIntegrationError("Unsupported additional-rule event contract version")
