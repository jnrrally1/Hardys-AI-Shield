"""Regression tests for shared evidence serialization primitives."""
import hashlib
import json
import unittest

from app.evidence_store_common import (
    canonical_evidence_json, domain_separated_sha256,
)


class EvidenceStoreCommonTests(unittest.TestCase):
    def test_canonical_json_matches_existing_v3_v4_serialization(self):
        value = {"z": [3, 2, 1], "a": {"text": "fictional"}}
        expected = json.dumps(value, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=True, allow_nan=False)
        self.assertEqual(canonical_evidence_json(value), expected)

    def test_digest_preserves_existing_domain_separator_and_digest(self):
        value = {"event_count": 2, "event_ids": ["SIM-a", "SIM-b"]}
        domain = "ug-ienabler-ai-shield/priority2-events-v3"
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False)
        expected = hashlib.sha256((domain + "\\0" + canonical).encode("utf-8")).hexdigest()
        self.assertEqual(domain_separated_sha256(domain, value), expected)

    def test_non_ascii_mode_is_explicit_and_deterministic(self):
        value = {"note": "fictional café"}
        ascii_json = canonical_evidence_json(value)
        unicode_json = canonical_evidence_json(value, ensure_ascii=False)
        self.assertNotEqual(ascii_json, unicode_json)
        self.assertEqual(canonical_evidence_json(value, ensure_ascii=False), unicode_json)

    def test_non_finite_values_and_empty_domain_are_rejected(self):
        with self.assertRaises(ValueError):
            canonical_evidence_json({"value": float("nan")})
        with self.assertRaises(ValueError):
            domain_separated_sha256("", {})


if __name__ == "__main__":
    unittest.main()
