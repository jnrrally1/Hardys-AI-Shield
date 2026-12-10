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

    def test_v3_event_digest_matches_non_ascii_golden_vector(self):
        events = [{
            "event_id": "SIM-" + "1" * 32 + "-0001",
            "event_type": "web_request_observed",
            "username": "fictional_user_01",
            "simulated_source_id": "sim_src_01",
            "timestamp": "2026-12-09T09:00:00Z",
            "simulated": True,
            "note": "fictional café 東京",
        }]
        actual = domain_separated_sha256(
            "ug-ienabler-ai-shield/priority2-events-v3", events
        )
        self.assertEqual(actual, "4428d429d66052c655c6fae8e8ec7f57e4617ee20dcecd0dc447cbc6dd4919db")

    def test_v3_evidence_digest_matches_non_ascii_golden_vector(self):
        events = [{
            "event_id": "SIM-" + "1" * 32 + "-0001",
            "event_type": "web_request_observed",
            "username": "fictional_user_01",
            "simulated_source_id": "sim_src_01",
            "timestamp": "2026-12-09T09:00:00Z",
            "simulated": True,
            "note": "fictional café 東京",
        }]
        alerts = [{
            "rule_id": "WEB-001",
            "related_event_ids": ["SIM-" + "1" * 32 + "-0001"],
            "message": "synthetic naïve résumé — café 東京",
        }]
        event_digest = domain_separated_sha256(
            "ug-ienabler-ai-shield/priority2-events-v3", events
        )
        material = {
            "event_digest": event_digest,
            "evidence_contract_version": "priority2-evidence-v1",
            "events": events,
            "alerts": alerts,
        }
        actual = domain_separated_sha256(
            "ug-ienabler-ai-shield/priority2-evidence-v1", material
        )
        self.assertEqual(actual, "d4ff9966813f330bbe45374c730ff26c92907fb6aa1e4b830addfcfe1e66031e")

    def test_v4_event_digest_matches_non_ascii_golden_vector(self):
        events = [{
            "event_id": "SIM-" + "2" * 32 + "-0001",
            "event_type": "service_health_observed",
            "simulated_source_id": "sim_src_02",
            "timestamp": "2026-12-09T09:30:00Z",
            "simulated": True,
            "service_ref": "SIMSERVICE-service001",
            "note": "fictional jalapeño 漢字",
        }]
        actual = domain_separated_sha256(
            "ug-ienabler-ai-shield/priority3-events-v4", events
        )
        self.assertEqual(actual, "4566964bf539296ede7950f1774817a50e713794102b8608fe85772681563d33")

    def test_v4_evidence_digest_matches_non_ascii_golden_vector(self):
        events = [{
            "event_id": "SIM-" + "2" * 32 + "-0001",
            "event_type": "service_health_observed",
            "simulated_source_id": "sim_src_02",
            "timestamp": "2026-12-09T09:30:00Z",
            "simulated": True,
            "service_ref": "SIMSERVICE-service001",
            "note": "fictional jalapeño 漢字",
        }]
        alerts = [{
            "rule_id": "INFRA-001",
            "related_event_ids": ["SIM-" + "2" * 32 + "-0001"],
            "message": "synthetic façade — 東京",
        }]
        event_digest = domain_separated_sha256(
            "ug-ienabler-ai-shield/priority3-events-v4", events
        )
        material = {
            "event_digest": event_digest,
            "evidence_contract_version": "priority3-evidence-v1",
            "events": events,
            "alerts": alerts,
        }
        actual = domain_separated_sha256(
            "ug-ienabler-ai-shield/priority3-evidence-v1", material
        )
        self.assertEqual(actual, "cebdc4bd71d9ca4293ed2d842ceabe21fb9f0e32b186bbef4e413486658282e8")

    def test_non_finite_values_and_empty_domain_are_rejected(self):
        with self.assertRaises(ValueError):
            canonical_evidence_json({"value": float("nan")})
        with self.assertRaises(ValueError):
            domain_separated_sha256("", {})


if __name__ == "__main__":
    unittest.main()
