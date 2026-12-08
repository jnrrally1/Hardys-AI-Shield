"""Tests for explicit and non-coercing event contract dispatch."""

import unittest
from datetime import datetime, timedelta, timezone

from app.event_contract_dispatch import (
    EventContractDispatchError, normalize_versioned_events,
)

BASE = datetime(2026, 8, 1, 9, 0, 0, tzinfo=timezone.utc)


def v1_event():
    return {
        "event_id": f"SIM-{1:032x}-0001",
        "username": "fictional_user_01",
        "event_type": "login_success",
        "simulated_source_id": "sim_src_01",
        "timestamp": BASE.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
    }


def v2_event():
    return {
        "event_id": f"SIM-{2:032x}-0001",
        "event_version": 2,
        "event_type": "session_created",
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": BASE.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        "session_ref": "SIMSESSION-dispatch02",
    }


class EventContractDispatchTests(unittest.TestCase):
    def test_routes_v1_and_v2_to_their_separate_parsers(self):
        self.assertEqual(normalize_versioned_events([v1_event()])["event_contract_version"], "v1")
        self.assertEqual(normalize_versioned_events([v2_event()])["event_contract_version"], "v2")

    def test_rejects_mixed_v1_and_v2_batches(self):
        with self.assertRaises(EventContractDispatchError):
            normalize_versioned_events([v1_event(), v2_event()])

    def test_rejects_boolean_and_unsupported_versions(self):
        for version in (True, 1, "2", 3):
            with self.subTest(version=version), self.assertRaises(EventContractDispatchError):
                normalize_versioned_events([dict(v2_event(), event_version=version)])

    def test_rejects_empty_and_non_object_batches(self):
        for events in ([], [{}], [v1_event(), None]):
            with self.subTest(events=events), self.assertRaises(EventContractDispatchError):
                normalize_versioned_events(events)

    def test_v1_event_with_added_version_field_is_not_silently_coerced(self):
        with self.assertRaises(EventContractDispatchError):
            normalize_versioned_events([dict(v1_event(), event_version=2)])


if __name__ == "__main__":
    unittest.main()
