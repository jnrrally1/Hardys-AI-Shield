"""Tests for read-only, source-severity-preserving additional alert triage."""
import unittest

from app.additional_alert_triage import (
    AdditionalAlertTriageError, build_additional_triage_rows,
)


class AdditionalAlertTriageTests(unittest.TestCase):
    def alert(self, rule_id="AUTH-004", severity="medium", timestamp="2026-01-01T00:00:00Z"):
        return {
            "rule_id": rule_id, "severity": severity,
            "detection_timestamp": timestamp,
            "related_event_ids": ["SIM-" + "a" * 32 + "-0001"],
            "message": "fictional detector message",
        }

    def test_rows_keep_contract_priority_and_detector_severity(self):
        rows = build_additional_triage_rows([
            self.alert("AUTH-004", "medium"),
            self.alert("INFRA-002", "high"),
            self.alert("ACCOUNT-004", "low"),
        ])
        self.assertEqual([row["rule_id"] for row in rows],
                         ["INFRA-002", "AUTH-004", "ACCOUNT-004"])
        self.assertEqual(rows[0]["contract_version"], "v4")
        self.assertEqual(rows[0]["priority"], 3)
        self.assertEqual(rows[0]["severity"], "high")

    def test_does_not_promote_or_rewrite_severity(self):
        source = self.alert(severity="low")
        before = dict(source)
        row = build_additional_triage_rows([source])[0]
        self.assertEqual(row["severity"], "low")
        self.assertEqual(source, before)

    def test_empty_list_is_a_valid_no_alert_result(self):
        self.assertEqual(build_additional_triage_rows([]), [])

    def test_rejects_unregistered_rule_and_invalid_severity(self):
        with self.assertRaises(AdditionalAlertTriageError):
            build_additional_triage_rows([self.alert("FAKE-999")])
        with self.assertRaises(AdditionalAlertTriageError):
            build_additional_triage_rows([self.alert(severity="urgent")])

    def test_rejects_malformed_references_and_timestamps(self):
        bad = self.alert()
        bad["related_event_ids"] = []
        with self.assertRaises(AdditionalAlertTriageError):
            build_additional_triage_rows([bad])
        bad = self.alert()
        bad["detection_timestamp"] = ""
        with self.assertRaises(AdditionalAlertTriageError):
            build_additional_triage_rows([bad])

    def test_rejects_non_string_messages(self):
        for invalid in (None, 7, [], {}):
            with self.subTest(message=invalid):
                alert = self.alert()
                alert["message"] = invalid
                with self.assertRaises(AdditionalAlertTriageError):
                    build_additional_triage_rows([alert])

    def test_missing_message_defaults_to_empty_string(self):
        alert = self.alert()
        alert.pop("message")
        self.assertEqual(build_additional_triage_rows([alert])[0]["message"], "")

    def test_requires_valid_timezone_aware_iso8601_timestamp(self):
        for invalid in ("not-a-timestamp", "2026-01-01T00:00:00", "2026-13-01T00:00:00Z"):
            with self.subTest(timestamp=invalid):
                with self.assertRaises(AdditionalAlertTriageError):
                    build_additional_triage_rows([self.alert(timestamp=invalid)])
        for valid in ("2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00"):
            with self.subTest(timestamp=valid):
                row = build_additional_triage_rows([self.alert(timestamp=valid)])[0]
                self.assertEqual(row["detection_timestamp"], valid)

    def test_rejects_non_list_and_non_object_alerts(self):
        with self.assertRaises(AdditionalAlertTriageError):
            build_additional_triage_rows({})
        with self.assertRaises(AdditionalAlertTriageError):
            build_additional_triage_rows(["not an alert"])


if __name__ == "__main__":
    unittest.main()
