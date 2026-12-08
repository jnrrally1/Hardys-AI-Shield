"""Synthetic-only contract tests for the standalone Priority 2 event parser."""

import unittest
from datetime import datetime, timedelta, timezone

from app.web_api_data_event_contract import (
    CONTRACT_ID, EVENT_VERSION, WebApiDataContractError,
    normalize_web_api_data_event, normalize_web_api_data_events,
)

BASE = datetime(2026, 9, 1, 12, 0, 0, tzinfo=timezone.utc)


def common(number, event_type, **fields):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": EVENT_VERSION,
        "event_type": event_type,
        "timestamp": BASE.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "simulated_source_id": "sim_src_01",
        **fields,
    }


def web(number=1, **changes):
    event = common(
        number, "web_request_observed", actor_ref="SIMUSER-01",
        route_template_id="route_profile", method="GET", status_code=200,
        indicator_codes=[], method_policy_result="allowed",
    )
    return {**event, **changes}


def api(number=2, **changes):
    event = common(
        number, "api_request_observed", client_ref="SIMCLIENT-01",
        route_template_id="route_results", method="GET", status_code=200,
        authn_result="success", authz_result="allowed",
        rate_limit_result="allowed",
    )
    return {**event, **changes}


def data_access(number=3, **changes):
    event = common(
        number, "data_access_observed", actor_ref="SIMUSER-01",
        actor_role="student", resource_owner_ref="SIMUSER-01",
        data_class="academic_record", operation="read", outcome="allowed",
        record_count_bucket=10,
    )
    return {**event, **changes}


def data_export(number=4, **changes):
    event = common(
        number, "data_export_observed", actor_ref="SIMUSER-02",
        actor_role="staff", data_class="aggregate_report",
        export_ref="SIMEXPORT-0001", outcome="allowed",
        record_count_bucket=100,
    )
    return {**event, **changes}


class WebApiDataEventContractTests(unittest.TestCase):
    def test_accepts_all_four_exact_event_shapes(self):
        for sample in (web(), api(), data_access(), data_export()):
            with self.subTest(event_type=sample["event_type"]):
                self.assertEqual(normalize_web_api_data_event(sample), sample)
        self.assertEqual(CONTRACT_ID, "web-api-data-event-v1")

    def test_rejects_missing_and_unknown_fields(self):
        valid = web()
        with self.assertRaises(WebApiDataContractError):
            normalize_web_api_data_event({k: v for k, v in valid.items() if k != "actor_ref"})
        with self.assertRaises(WebApiDataContractError):
            normalize_web_api_data_event({**valid, "raw_request_body": "must never be accepted"})

    def test_rejects_unknown_event_types_and_unsupported_versions(self):
        for sample in (
            {**web(), "event_type": "login_success"},
            {**web(), "event_version": 2},
            {**web(), "event_version": True},
            {**web(), "event_version": "1"},
        ):
            with self.subTest(sample=sample), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_event(sample)

    def test_rejects_non_synthetic_and_malformed_identifiers(self):
        for sample in (
            {**web(), "simulated": False},
            {**web(), "event_id": "real-event-id"},
            {**web(), "simulated_source_id": "192.0.2.1"},
            {**web(), "actor_ref": "actual-student-id"},
            {**api(), "client_ref": "real-api-key"},
            {**data_export(), "export_ref": "SIMEXPORT-0000"},
        ):
            with self.subTest(sample=sample), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_event(sample)

    def test_rejects_malformed_or_invalid_utc_timestamps(self):
        for timestamp in (
            "2026-09-01T12:00:00+00:00",
            "2026-02-30T12:00:00Z",
            "2026-09-01T12:00Z",
        ):
            with self.subTest(timestamp=timestamp), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_event(web(timestamp=timestamp))

    def test_web_enums_status_codes_and_indicator_lists_are_strict(self):
        invalid = (
            {"method": "TRACE"},
            {"status_code": True},
            {"status_code": 99},
            {"status_code": 600},
            {"indicator_codes": "traversal_marker"},
            {"indicator_codes": ["unknown_marker"]},
            {"indicator_codes": ["traversal_marker", "traversal_marker"]},
            {"indicator_codes": ["traversal_marker"] * 5},
            {"method_policy_result": "maybe"},
        )
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_event(web(**changes))

    def test_api_cross_field_decisions_are_consistent(self):
        invalid = (
            {"authn_result": "failed"},
            {"authn_result": "failed", "authz_result": "not_applicable", "rate_limit_result": "allowed"},
            {"authz_result": "not_applicable"},
            {"rate_limit_result": "limited"},
            {"authz_result": "unknown"},
        )
        for changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_event(api(**changes))
        failed = api(authn_result="failed", authz_result="not_applicable",
                     rate_limit_result="not_applicable")
        self.assertEqual(normalize_web_api_data_event(failed), failed)
        denied_and_limited = api(authz_result="denied", rate_limit_result="limited")
        self.assertEqual(normalize_web_api_data_event(denied_and_limited), denied_and_limited)

    def test_data_roles_classes_outcomes_and_count_buckets_are_strict(self):
        invalid = (
            (data_access(), {"actor_role": "root"}),
            (data_access(), {"data_class": "unlisted"}),
            (data_access(), {"operation": "delete"}),
            (data_access(), {"outcome": "unknown"}),
            (data_access(), {"record_count_bucket": True}),
            (data_access(), {"record_count_bucket": 0}),
            (data_access(), {"record_count_bucket": 11}),
            (data_export(), {"export_ref": "real-export"}),
            (data_export(), {"record_count_bucket": "100"}),
        )
        for sample, changes in invalid:
            with self.subTest(changes=changes), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_event({**sample, **changes})

    def test_duplicate_ids_and_late_invalid_event_reject_the_whole_batch(self):
        first = web(20)
        duplicate = dict(first)
        with self.assertRaises(WebApiDataContractError):
            normalize_web_api_data_events([first, duplicate])
        valid = api(21)
        invalid_late = {**data_export(22), "simulated": False}
        with self.assertRaises(WebApiDataContractError):
            normalize_web_api_data_events([first, valid, invalid_late])

    def test_empty_and_non_object_batches_are_rejected(self):
        for batch in ([], [{}], [web(), None], "not-a-batch"):
            with self.subTest(batch=batch), self.assertRaises(WebApiDataContractError):
                normalize_web_api_data_events(batch)

    def test_valid_batch_preserves_events_without_coercion(self):
        batch = [web(30), api(31), data_access(32), data_export(33)]
        normalized = normalize_web_api_data_events(batch)
        self.assertEqual(normalized, batch)
        self.assertIsNot(normalized[0]["indicator_codes"], batch[0]["indicator_codes"])


if __name__ == "__main__":
    unittest.main()
