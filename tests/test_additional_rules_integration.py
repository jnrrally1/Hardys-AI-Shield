"""Integration facade tests across the four strictly separate event contracts."""
import unittest

from app.additional_evaluation import build_additional_scenarios
from app.additional_rules_integration import (
    RULE_CONTRACTS, detect_additional_rules, get_additional_rule_catalogue,
    AdditionalRuleIntegrationError,
)
from app.priority2_complete_synthetic_scenarios import build_priority2_complete_scenarios
from app.priority3_synthetic_scenarios import build_priority3_scenarios


class AdditionalRulesIntegrationTests(unittest.TestCase):
    def test_catalogue_registers_all_sixty_two_additional_rules(self):
        catalogue = get_additional_rule_catalogue()
        self.assertEqual(len(catalogue), 62)
        self.assertEqual(len(RULE_CONTRACTS), 62)
        self.assertEqual(len({item["rule_id"] for item in catalogue}), 62)
        self.assertEqual(sum(item["priority"] == 1 for item in catalogue), 12)
        self.assertEqual(sum(item["priority"] == 2 for item in catalogue), 30)
        self.assertEqual(sum(item["priority"] == 3 for item in catalogue), 20)

    def test_routes_each_contract_to_its_own_priority_dispatcher(self):
        p1_v1 = next(s for s in build_additional_scenarios()
                     if s["contract_version"] == "v1" and s["expected_alert"])
        p1_v2 = next(s for s in build_additional_scenarios()
                     if s["contract_version"] == "v2" and s["expected_alert"])
        p2 = next(s for s in build_priority2_complete_scenarios()
                  if s["expected_rule_ids"])
        p3 = build_priority3_scenarios()[0]

        outputs = [
            detect_additional_rules("v1", p1_v1["events"]),
            detect_additional_rules("v2", p1_v2["events"], p1_v2["baseline"]),
            detect_additional_rules("v3", p2["events"]),
            detect_additional_rules("v4", p3["events"]),
        ]
        expected = [
            p1_v1["rule_id"],
            p1_v2["rule_id"],
            p2["expected_rule_ids"][0],
            p3["expected_rule_ids"][0],
        ]
        for alerts, rule_id in zip(outputs, expected):
            self.assertIn(rule_id, {alert["rule_id"] for alert in alerts})

    def test_v2_requires_explicit_baseline_and_other_versions_reject_it(self):
        case = next(s for s in build_additional_scenarios()
                    if s["contract_version"] == "v2")
        with self.assertRaises(AdditionalRuleIntegrationError):
            detect_additional_rules("v2", case["events"])
        with self.assertRaises(AdditionalRuleIntegrationError):
            detect_additional_rules("v1", build_additional_scenarios()[0]["events"],
                                    baseline=case["baseline"])

    def test_unknown_contract_version_is_rejected(self):
        with self.assertRaises(AdditionalRuleIntegrationError):
            detect_additional_rules("v5", [])


if __name__ == "__main__":
    unittest.main()
