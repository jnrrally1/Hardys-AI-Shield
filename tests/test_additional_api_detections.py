"""Synthetic-only boundary and distinct-entity tests for Priority 2 API detectors."""

import unittest
from datetime import datetime, timedelta, timezone

from app.additional_api_detections import (
    detect_api_endpoint_enumeration, detect_api_rate_limit_repetition,
    detect_api_authorization_denial_fanout, detect_api_failed_authentication_burst,
)

BASE = datetime(2026, 10, 2, 9, 0, 0, tzinfo=timezone.utc)
ROUTES = (
    "route_login", "route_profile", "route_results", "route_registration",
    "route_records", "route_export", "route_admin", "route_dashboard",
)


def api(number, seconds, **changes):
    event = {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 1,
        "event_type": "api_request_observed",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "simulated_source_id": "sim_src_01",
        "client_ref": "SIMCLIENT-01",
        "route_template_id": "route_profile",
        "method": "GET",
        "status_code": 200,
        "authn_result": "success",
        "authz_result": "allowed",
        "rate_limit_result": "allowed",
    }
    return {**event, **changes}


class PriorityTwoApiDetectionTests(unittest.TestCase):
    def test_api001_counts_distinct_routes_with_inclusive_window(self):
        events = [api(i + 1, i * 40, route_template_id=route) for i, route in enumerate(ROUTES)]
        alerts = detect_api_endpoint_enumeration(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-001")
        self.assertEqual(alerts[0]["distinct_route_count"], 8)
        self.assertEqual(detect_api_endpoint_enumeration(events[:-1]), [])

    def test_api001_separates_clients_and_excludes_out_of_window_route(self):
        events = [api(i + 20, i * 50, route_template_id=route) for i, route in enumerate(ROUTES[:4])]
        events += [api(i + 30, i * 50, route_template_id=route, client_ref="SIMCLIENT-02")
                   for i, route in enumerate(ROUTES[4:])]
        self.assertEqual(detect_api_endpoint_enumeration(events), [])
        outside = [api(i + 40, i * 50, route_template_id=route) for i, route in enumerate(ROUTES)]
        outside[-1]["timestamp"] = (BASE + timedelta(seconds=301)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(detect_api_endpoint_enumeration(outside), [])

    def test_api002_counts_only_explicit_limited_decisions(self):
        events = [
            api(50, 0, rate_limit_result="limited", authz_result="denied"),
            api(51, 50, rate_limit_result="limited", authz_result="denied"),
            api(52, 100, rate_limit_result="limited", authz_result="denied"),
            api(53, 150, rate_limit_result="limited", authz_result="denied"),
            api(54, 300, rate_limit_result="limited", authz_result="denied"),
        ]
        alerts = detect_api_rate_limit_repetition(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-002")
        self.assertEqual(alerts[0]["count"], 5)
        self.assertEqual(detect_api_rate_limit_repetition([
            *events[:4], api(55, 301, rate_limit_result="limited", authz_result="denied"),
        ]), [])

    def test_api003_counts_distinct_denied_routes_not_duplicate_rows(self):
        events = [api(i + 60, i * 50, route_template_id=route, authz_result="denied")
                  for i, route in enumerate(ROUTES[:5])]
        self.assertEqual(len(detect_api_authorization_denial_fanout(events)), 1)
        duplicates = [
            api(70, 0, authz_result="denied"),
            api(71, 50, authz_result="denied"),
            api(72, 100, authz_result="denied"),
            api(73, 150, authz_result="denied"),
            api(74, 200, authz_result="denied"),
        ]
        self.assertEqual(detect_api_authorization_denial_fanout(duplicates), [])

    def test_api004_counts_only_failed_authentication(self):
        events = [api(i + 80, i * 60, authn_result="failed",
                      authz_result="not_applicable", rate_limit_result="not_applicable")
                  for i in range(5)]
        alerts = detect_api_failed_authentication_burst(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "API-004")
        self.assertEqual(alerts[0]["count"], 5)
        self.assertEqual(detect_api_failed_authentication_burst([
            *events[:4],
            api(90, 301, authn_result="failed",
                authz_result="not_applicable", rate_limit_result="not_applicable"),
        ]), [])

    def test_all_api_detectors_reject_malformed_late_events(self):
        valid = api(100, 0)
        invalid = {**api(101, 1), "client_ref": "real-api-key"}
        for detector in (
            detect_api_endpoint_enumeration, detect_api_rate_limit_repetition,
            detect_api_authorization_denial_fanout, detect_api_failed_authentication_burst,
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_api_detector_thresholds_reject_boolean_values(self):
        for detector, keyword in (
            (detect_api_endpoint_enumeration, "minimum_routes"),
            (detect_api_rate_limit_repetition, "minimum_limited"),
            (detect_api_authorization_denial_fanout, "minimum_routes"),
            (detect_api_failed_authentication_burst, "minimum_failures"),
        ):
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([api(110, 0)], **{keyword: True})

    def test_api_results_are_deterministic_for_reversed_input(self):
        events = [api(i + 120, i * 10, route_template_id=route) for i, route in enumerate(ROUTES)]
        self.assertEqual(
            detect_api_endpoint_enumeration(events),
            detect_api_endpoint_enumeration(list(reversed(events))),
        )


if __name__ == "__main__":
    unittest.main()
