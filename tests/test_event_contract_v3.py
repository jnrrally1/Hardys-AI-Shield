"""Synthetic-only tests for Priority 2 event-contract v3."""

import unittest
from datetime import datetime, timezone

from app.event_contract_v3 import (
    normalize_v3_event, normalize_v3_events,
)


TIMESTAMP = datetime(2026, 9, 1, 9, 0, 0, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def common(number, kind):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "event_type": kind,
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": TIMESTAMP,
        "simulated": True,
    }


def web(number=1, **changes):
    return {
        **common(number, "web_request_observed"),
        "request_ref": "SIMREF-request001",
        "endpoint_class": "login",
        "http_method": "POST",
        "path_class": "known",
        "pattern_codes": ["sqli"],
        "origin_class": "same_site",
        "csrf_decision": "passed",
        "request_shape": "well_formed",
        "response_class": "denied",
        **changes,
    }


def api(number=2, **changes):
    return {
        **common(number, "api_request_observed"),
        "request_ref": "SIMREF-request002",
        "endpoint_class": "results_read",
        "token_ref": "SIMTOKEN-token0002",
        "target_username": "fictional_user_01",
        "actor_role": "student",
        "authentication_decision": "valid",
        "authorization_decision": "allowed",
        "rate_limit_decision": "within_limit",
        "parameter_profile": "expected",
        "response_class": "success",
        **changes,
    }


def data_access(number=3, **changes):
    return {
        **common(number, "data_access_observed"),
        "operation_ref": "SIMREF-operation003",
        "data_flow_ref": "SIMREF-flow00003",
        "operation_type": "read",
        "record_category": "results",
        "record_count": 10,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "sensitivity": "sensitive",
        **changes,
    }


def data_export(number=4, **changes):
    return {
        **common(number, "data_export_observed"),
        "operation_ref": "SIMREF-operation004",
        "data_flow_ref": "SIMREF-flow00004",
        "export_ref": "SIMREF-export0004",
        "record_category": "results",
        "record_count": 10,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "export_format": "csv",
        **changes,
    }


class EventContractV3Tests(unittest.TestCase):
    def test_accepts_all_four_exact_event_shapes(self):
        for sample in (web(), api(), data_access(), data_export()):
            with self.subTest(event_type=sample["event_type"]):
                self.assertEqual(normalize_v3_event(sample), sample)

    def test_rejects_missing_and_unknown_fields(self):
        sample = web()
        with self.assertRaises(ValueError):
            normalize_v3_event({key: value for key, value in sample.items() if key != "request_ref"})
        with self.assertRaises(ValueError):
            normalize_v3_event({**sample, "raw_body": "not allowed"})

    def test_rejects_wrong_version_boolean_and_non_synthetic_input(self):
        for sample in (
            {**web(), "event_version": 2},
            {**web(), "event_version": True},
            {**web(), "simulated": False},
        ):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                normalize_v3_event(sample)

    def test_rejects_raw_token_and_unallowlisted_pattern_values(self):
        for sample in (
            {**api(), "token_ref": "real-bearer-token"},
            {**web(), "pattern_codes": ["<script>"]},
            {**web(), "pattern_codes": ["sqli", "sqli"]},
        ):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                normalize_v3_event(sample)

    def test_rejects_invalid_count_and_boolean_count(self):
        for sample in (
            {**data_access(), "record_count": True},
            {**data_access(), "record_count": 10_001},
            {**data_export(), "record_count": -1},
        ):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                normalize_v3_event(sample)

    def test_rejects_duplicate_event_ids_and_unique_references(self):
        with self.assertRaises(ValueError):
            normalize_v3_events([web(), {**web(), "request_ref": "SIMREF-request002"}])
        with self.assertRaises(ValueError):
            normalize_v3_events([data_access(), {**data_export(), "operation_ref": "SIMREF-operation003"}])
        with self.assertRaises(ValueError):
            normalize_v3_events([web(), {**api(), "event_id": f"SIM-{5:032x}-0001",
                                         "request_ref": "SIMREF-request001"}])

    def test_rejects_empty_or_mixed_contract_batches(self):
        with self.assertRaises(ValueError):
            normalize_v3_events([])
        with self.assertRaises(ValueError):
            normalize_v3_events([web(), {**api(), "event_version": 2}])

    def test_data_flow_reference_can_correlate_access_and_export(self):
        access = data_access()
        export = data_export(number=5, data_flow_ref=access["data_flow_ref"])
        normalized = normalize_v3_events([access, export])
        self.assertEqual(len(normalized), 2)


if __name__ == "__main__":
    unittest.main()
