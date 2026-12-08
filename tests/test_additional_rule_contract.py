"""Tests for the isolated Priority 1 additional-rule registry."""
import unittest

from app.additional_rule_contract import (
    CONTRACT_VERSION, RULES, AdditionalRuleContractError,
    get_rule_spec, validate_additional_alert, validate_rule_configuration,
)


class AdditionalRuleContractTests(unittest.TestCase):
    def test_registry_is_versioned_and_contains_exactly_six_additional_rules(self):
        self.assertEqual(CONTRACT_VERSION, "additional-rules-v1")
        self.assertEqual(set(RULES), {
            "AUTH-004", "AUTH-005", "AUTH-006",
            "ACCOUNT-004", "ACCOUNT-005", "ACCOUNT-006",
        })

    def test_all_default_configurations_validate(self):
        for rule_id, spec in RULES.items():
            config = {field: bounds[0] for field, bounds in spec["config"].items()}
            self.assertEqual(validate_rule_configuration(rule_id, config), config)

    def test_configuration_rejects_unknown_missing_boolean_and_out_of_range_values(self):
        valid = {"minimum_failures": 3, "time_window_seconds": 300}
        self.assertEqual(validate_rule_configuration("AUTH-004", valid), valid)
        invalid = [
            {"minimum_failures": 3, "time_window_seconds": 300, "extra": 1},
            {"minimum_failures": True, "time_window_seconds": 300},
            {"minimum_failures": 0, "time_window_seconds": 300},
            {"minimum_failures": 3, "time_window_seconds": 86_401},
            {"minimum_failures": 3},
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(AdditionalRuleContractError):
                validate_rule_configuration("AUTH-004", value)

    def test_unknown_rule_is_rejected(self):
        with self.assertRaises(AdditionalRuleContractError):
            get_rule_spec("AUTH-999")

    def test_alert_envelope_accepts_valid_synthetic_alert(self):
        alert = {
            "rule_id": "AUTH-004",
            "rule": "failed_login_burst_then_success",
            "username": "fictional_user_01",
            "count": 3,
            "minimum_failures": 3,
            "related_event_ids": [
                "SIM-00000000000000000000000000000001-0001",
                "SIM-00000000000000000000000000000002-0001",
                "SIM-00000000000000000000000000000003-0001",
                "SIM-00000000000000000000000000000004-0001",
            ],
            "detection_timestamp": "2026-04-01T09:05:01Z",
            "time_window_seconds": 300,
            "severity": "medium",
            "message": "Synthetic sequence observed.",
        }
        self.assertEqual(validate_additional_alert("AUTH-004", alert), alert)

    def test_alert_rejects_unhashable_account_value(self):
        alert = {
            "rule_id": "ACCOUNT-004",
            "rule": "recovery_request_then_login",
            "username": ["fictional_user_01"],
            "count": 2,
            "related_event_ids": [
                "SIM-00000000000000000000000000000001-0001",
                "SIM-00000000000000000000000000000002-0001",
            ],
            "detection_timestamp": "2026-04-01T09:05:01Z",
            "time_window_seconds": 1800,
            "severity": "low",
            "message": "Synthetic sequence observed.",
        }
        with self.assertRaises(AdditionalRuleContractError):
            validate_additional_alert("ACCOUNT-004", alert)

    def test_alert_rejects_rule_severity_account_and_reference_mismatches(self):
        base = {
            "rule_id": "ACCOUNT-004",
            "rule": "recovery_request_then_login",
            "username": "fictional_user_01",
            "count": 2,
            "related_event_ids": [
                "SIM-00000000000000000000000000000001-0001",
                "SIM-00000000000000000000000000000002-0001",
            ],
            "detection_timestamp": "2026-04-01T09:05:01Z",
            "time_window_seconds": 1800,
            "severity": "low",
            "message": "Synthetic sequence observed.",
        }
        self.assertEqual(validate_additional_alert("ACCOUNT-004", base), base)
        for changed in (
            {**base, "severity": "high"},
            {**base, "username": "real_person"},
            {**base, "related_event_ids": ["not-an-event-id"]},
            {**base, "detection_timestamp": "2026-99-99T99:99:99Z"},
            {**base, "rule": "made_up_rule"},
        ):
            with self.subTest(changed=changed), self.assertRaises(AdditionalRuleContractError):
                validate_additional_alert("ACCOUNT-004", changed)


if __name__ == "__main__":
    unittest.main()
