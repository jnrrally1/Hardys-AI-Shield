"""Complete 60-scenario fixed-label corpus for all 30 Priority 2 rules.

Labels are authored independently in the WEB, API, and DATA scenario modules.
The combined evaluation is specifically intended to expose cross-priority false
positives; it is not a measure of real-world detection accuracy.
"""
from app.priority2_evaluation import evaluate_priority2_labeled_scenarios
from app.priority2_synthetic_scenarios import build_priority2_web_scenarios
from app.priority2_synthetic_api_scenarios import build_priority2_api_scenarios
from app.priority2_synthetic_data_scenarios import build_priority2_data_scenarios

PRIORITY2_ALL_RULE_IDS = frozenset(
    [f"WEB-{number:03d}" for number in range(1, 11)]
    + [f"API-{number:03d}" for number in range(1, 11)]
    + [f"DATA-{number:03d}" for number in range(1, 11)]
)


def build_priority2_complete_scenarios():
    """Combine 20 WEB, 20 API, and 20 DATA scenarios without rewriting labels."""
    scenarios = (
        build_priority2_web_scenarios()
        + build_priority2_api_scenarios()
        + build_priority2_data_scenarios()
    )
    ids = [scenario["scenario_id"] for scenario in scenarios]
    if len(ids) != len(set(ids)):
        raise ValueError("Combined Priority 2 scenario IDs must be unique")
    return scenarios


def evaluate_priority2_complete_scenarios():
    """Evaluate all 30 rules against all 60 fixed-label scenarios."""
    return evaluate_priority2_labeled_scenarios(
        build_priority2_complete_scenarios(),
        required_rule_ids=PRIORITY2_ALL_RULE_IDS,
    )
