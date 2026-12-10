"""Bounded Priority 1 measurement harness tests."""
import unittest

from app.additional_evaluation import build_additional_scenarios
from app.additional_benchmark import benchmark_additional_rules


class AdditionalBenchmarkTests(unittest.TestCase):
    def test_v1_and_v2_measurement_only_reports(self):
        scenarios = build_additional_scenarios()
        for version in ("v1", "v2"):
            case = next(item for item in scenarios if item["contract_version"] == version)
            result = benchmark_additional_rules(case["events"], version, case["baseline"], repeats=3)
            self.assertEqual(result["event_count"], len(case["events"]))
            self.assertEqual(result["repeat_count"], 3)
            self.assertEqual(result["acceptance_status"], "measurement_only_no_threshold_configured")

    def test_rejects_unbounded_repeat_count(self):
        case = build_additional_scenarios()[0]
        with self.assertRaises(ValueError):
            benchmark_additional_rules(case["events"], "v1", repeats=2)


if __name__ == "__main__":
    unittest.main()
