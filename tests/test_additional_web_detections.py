"""Synthetic-only boundary and determinism tests for Priority 2 web detectors."""

import unittest
from datetime import datetime, timedelta, timezone

from app.additional_web_detections import (
    detect_traversal_indicator_burst, detect_injection_indicator_burst,
    detect_disallowed_method_route_attempts, detect_http_error_burst,
)

BASE = datetime(2026, 10, 1, 9, 0, 0, tzinfo=timezone.utc)


def web(number, seconds, **changes):
    event = {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 1,
        "event_type": "web_request_observed",
        "timestamp": (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "simulated_source_id": "sim_src_01",
        "actor_ref": "SIMUSER-01",
        "route_template_id": "route_profile",
        "method": "GET",
        "status_code": 200,
        "indicator_codes": [],
        "method_policy_result": "allowed",
    }
    return {**event, **changes}


class PriorityTwoWebDetectionTests(unittest.TestCase):
    def test_web001_requires_three_traversal_marker_requests_inclusive_window(self):
        events = [
            web(1, 0, indicator_codes=["traversal_marker"]),
            web(2, 150, indicator_codes=["traversal_marker"]),
            web(3, 300, indicator_codes=["traversal_marker"]),
        ]
        alerts = detect_traversal_indicator_burst(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "WEB-001")
        self.assertEqual(alerts[0]["count"], 3)
        self.assertEqual(detect_traversal_indicator_burst([
            events[0], events[1], web(4, 301, indicator_codes=["traversal_marker"]),
        ]), [])

    def test_web001_ignores_other_indicator_codes_and_other_event_types(self):
        events = [
            web(10, 0, indicator_codes=["sql_injection_marker"]),
            web(11, 1, indicator_codes=["malformed_encoding_marker"]),
        ]
        self.assertEqual(detect_traversal_indicator_burst(events), [])

    def test_web002_groups_by_source_and_route_and_counts_requests_once(self):
        events = [
            web(20, 0, indicator_codes=["sql_injection_marker", "script_injection_marker"]),
            web(21, 100, indicator_codes=["sql_injection_marker"]),
            web(22, 300, indicator_codes=["script_injection_marker"]),
        ]
        self.assertEqual(len(detect_injection_indicator_burst(events)), 1)
        split_route = [events[0], events[1], web(
            23, 200, route_template_id="route_results",
            indicator_codes=["script_injection_marker"],
        )]
        self.assertEqual(detect_injection_indicator_burst(split_route), [])

    def test_web003_requires_explicit_disallowed_policy_result(self):
        events = [
            web(30, 0, method="DELETE", method_policy_result="disallowed"),
            web(31, 100, method="PUT", method_policy_result="disallowed"),
            web(32, 300, method="PATCH", method_policy_result="disallowed"),
        ]
        alerts = detect_disallowed_method_route_attempts(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "WEB-003")
        self.assertEqual(alerts[0]["route_template_id"], "route_profile")
        self.assertEqual(detect_disallowed_method_route_attempts([
            events[0], events[1], web(33, 200, method_policy_result="allowed"),
        ]), [])

    def test_web004_counts_only_4xx_and_5xx_responses(self):
        events = [web(i, i * 10, status_code=429 if i % 2 else 500) for i in range(40, 50)]
        alerts = detect_http_error_burst(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "WEB-004")
        self.assertEqual(alerts[0]["count"], 10)
        quiet = [web(i, i * 10, status_code=399 if i % 2 else 200) for i in range(50, 60)]
        self.assertEqual(detect_http_error_burst(quiet), [])

    def test_each_detector_rejects_a_late_invalid_event(self):
        valid = web(60, 0)
        invalid = {**web(61, 1), "simulated": False}
        detectors = (
            detect_traversal_indicator_burst, detect_injection_indicator_burst,
            detect_disallowed_method_route_attempts, detect_http_error_burst,
        )
        for detector in detectors:
            with self.subTest(detector=detector.__name__), self.assertRaises(ValueError):
                detector([valid, invalid])

    def test_threshold_parameters_reject_booleans_and_out_of_range_values(self):
        for detector, parameter in (
            (detect_traversal_indicator_burst, "minimum_requests"),
            (detect_injection_indicator_burst, "minimum_requests"),
            (detect_disallowed_method_route_attempts, "minimum_attempts"),
            (detect_http_error_burst, "minimum_responses"),
        ):
            with self.subTest(detector=detector.__name__):
                with self.assertRaises(ValueError):
                    detector([web(70, 0)], **{parameter: True})
                with self.assertRaises(ValueError):
                    detector([web(71, 0)], **{parameter: 0})

    def test_all_web_detectors_are_input_order_deterministic(self):
        events = [
            web(80, 0, indicator_codes=["traversal_marker"]),
            web(81, 50, indicator_codes=["traversal_marker"]),
            web(82, 100, indicator_codes=["traversal_marker"]),
        ]
        self.assertEqual(
            detect_traversal_indicator_burst(events),
            detect_traversal_indicator_burst(list(reversed(events))),
        )


if __name__ == "__main__":
    unittest.main()
