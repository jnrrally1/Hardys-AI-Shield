"""Tests for the proposed Priority 2 catalogue only; no detector behavior is implied."""

import unittest

from app.additional_priority2_catalogue import PRIORITY2_RULES, BATCHES


class PriorityTwoCatalogueTests(unittest.TestCase):
    def test_catalogue_contains_exactly_thirty_unique_rule_ids(self):
        expected = (
            [f"WEB-{number:03d}" for number in range(1, 11)]
            + [f"API-{number:03d}" for number in range(1, 11)]
            + [f"DATA-{number:03d}" for number in range(1, 11)]
        )
        self.assertEqual(list(PRIORITY2_RULES), expected)
        self.assertEqual(len(set(PRIORITY2_RULES)), 30)

    def test_every_rule_has_a_name_definition_and_domain(self):
        for rule_id, (name, definition, domain) in PRIORITY2_RULES.items():
            with self.subTest(rule_id=rule_id):
                self.assertTrue(name.strip())
                self.assertTrue(definition.strip())
                self.assertIn(domain, {"web", "api", "data"})

    def test_ten_batches_cover_every_rule_once_in_groups_of_three(self):
        flattened = [rule_id for batch in BATCHES for rule_id in batch]
        self.assertEqual(len(BATCHES), 10)
        self.assertTrue(all(len(batch) == 3 for batch in BATCHES))
        self.assertEqual(set(flattened), set(PRIORITY2_RULES))
        self.assertEqual(len(flattened), len(set(flattened)))

    def test_catalogue_is_immutable(self):
        with self.assertRaises(TypeError):
            PRIORITY2_RULES["WEB-999"] = ("invented", "invented", "web")


if __name__ == "__main__":
    unittest.main()
