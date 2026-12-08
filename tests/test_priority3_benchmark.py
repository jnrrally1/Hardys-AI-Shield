"""Bounded Priority 3 benchmark harness tests."""
import unittest

from app.priority3_benchmark import benchmark_priority3_rules
from app.priority3_synthetic_scenarios import build_priority3_scenarios


class Priority3BenchmarkTests(unittest.TestCase):
    def test_reports_measurements_without_claiming_acceptance(self):
        events = build_priority3_scenarios()[0]["events"]
        result = benchmark_priority3_rules(events, repeats=3)
        self.assertEqual(result["event_count"], len(events))
        self.assertEqual(result["repeat_count"], 3)
        self.assertEqual(result["acceptance_status"], "measurement_only_no_threshold_configured")

    def test_rejects_invalid_repeat_count(self):
        events = build_priority3_scenarios()[0]["events"]
        with self.assertRaises(ValueError):
            benchmark_priority3_rules(events, repeats=2)


if __name__ == "__main__":
    unittest.main()
