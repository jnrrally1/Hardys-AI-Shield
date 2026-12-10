"""Tests for synthetic cross-contract correlation."""
import unittest
from datetime import datetime, timedelta

from app.cross_contract_correlation import (
    CrossContractCorrelationError,
    correlate_cross_contract_events,
)


def event_id(number):
    return "SIM-" + f"{number:032x}" + "-0001"


def timestamp(second):
    return (datetime(2026, 1, 1, 10, 0, 0) + timedelta(seconds=second)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def v1(number, kind, user="fictional_user_01", second=0, source="sim_src_01"):
    return {
        "event_id": event_id(number), "username": user, "event_type": kind,
        "simulated_source_id": source,
        "timestamp": timestamp(second), "simulated": True,
    }


def v2_role_change(number=10, actor="fictional_user_01", target="fictional_user_02",
                   second=20, source="sim_src_01"):
    return {
        "event_id": event_id(number), "event_version": 2,
        "event_type": "role_changed", "username": target,
        "simulated_source_id": source,
        "timestamp": timestamp(second), "simulated": True,
        "change_ref": "SIMREF-change" + f"{number:08d}", "actor_username": actor,
        "target_username": target, "role_before": "student", "role_after": "staff",
    }


def v3_export(number=20, actor="fictional_user_01", owner="fictional_user_02",
              second=30, source="sim_src_01", decision="allowed"):
    return {
        "event_id": event_id(number), "event_version": 3,
        "event_type": "data_export_observed", "username": actor,
        "simulated_source_id": source,
        "timestamp": timestamp(second), "simulated": True,
        "operation_ref": "SIMREF-operation" + f"{number:08d}",
        "data_flow_ref": "SIMREF-flow" + f"{number:08d}",
        "export_ref": "SIMREF-export" + f"{number:08d}",
        "record_category": "results", "record_count": 25,
        "owner_username": owner, "authorization_decision": decision,
        "export_format": "csv",
    }


def v4_health(number=30, second=31, source="sim_src_01"):
    return {
        "event_id": event_id(number), "event_version": 4,
        "event_type": "service_health_observed",
        "simulated_source_id": source,
        "timestamp": timestamp(second), "simulated": True,
        "service_ref": "SIMSERVICE-service001",
        "health_state": "unhealthy", "failure_code": "probe_failed",
    }



def v1_reset(number, second, user="fictional_user_03", source="sim_src_02"):
    return v1(number, "password_reset_requested", user=user, second=second, source=source)


def v2_session(number=42, second=20, user="fictional_user_03", source="sim_src_02"):
    return {
        "event_id": event_id(number), "event_version": 2,
        "event_type": "session_created", "username": user,
        "simulated_source_id": source,
        "timestamp": timestamp(second), "simulated": True,
        "session_ref": "SIMSESSION-session" + f"{number:04d}",
    }


def v3_api(number=43, second=30, user="fictional_user_03", source="sim_src_02",
           authentication="invalid", authorization="allowed", response="success"):
    return {
        "event_id": event_id(number), "event_version": 3,
        "event_type": "api_request_observed", "username": user,
        "simulated_source_id": source,
        "timestamp": timestamp(second), "simulated": True,
        "request_ref": "SIMREF-request" + f"{number:08d}", "endpoint_class": "admin_role",
        "token_ref": "SIMTOKEN-token" + f"{number:08d}", "target_username": "fictional_user_02",
        "actor_role": "student", "authentication_decision": authentication,
        "authorization_decision": authorization, "rate_limit_decision": "within_limit",
        "parameter_profile": "expected", "response_class": response,
    }


def recovery_chain():
    return {
        "v1": [
            v1_reset(40, 1), v1_reset(41, 2),
        ],
        "v2": [v2_session()],
        "v3": [v3_api()],
        "v4": [],
    }


def chain():
    return {
        "v1": [
            v1(1, "login_failed", second=1),
            v1(2, "login_failed", second=2),
            v1(3, "login_failed", second=3),
            v1(4, "login_success", second=10),
        ],
        "v2": [v2_role_change()],
        "v3": [v3_export()],
        "v4": [],
    }


class CrossContractCorrelationTests(unittest.TestCase):
    def test_correlates_auth_privilege_and_sensitive_data_chain(self):
        incidents = correlate_cross_contract_events(chain())
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertEqual(incident["correlation_rule_id"], "CORR-001")
        self.assertEqual(incident["contributing_contracts"], ["v1", "v2", "v3"])
        self.assertEqual(len(incident["contributing_event_ids"]), 6)
        self.assertEqual(incident["status"], "advisory_review")

    def test_infrastructure_event_is_context_not_attribution(self):
        events = chain()
        events["v4"] = [v4_health()]
        incident = correlate_cross_contract_events(events)[0]
        self.assertEqual(incident["environment_context_event_ids"], [event_id(30)])
        self.assertNotIn("v4", incident["contributing_contracts"])

    def test_negative_without_three_failed_logins(self):
        events = chain()
        events["v1"] = events["v1"][1:]
        self.assertEqual(correlate_cross_contract_events(events), [])

    def test_negative_for_denied_export(self):
        events = chain()
        events["v3"] = [v3_export(decision="denied")]
        self.assertEqual(correlate_cross_contract_events(events), [])

    def test_negative_for_wrong_actor_source_or_target(self):
        cases = []
        actor_mismatch = chain()
        actor_mismatch["v2"] = [v2_role_change(actor="fictional_user_03")]
        cases.append(actor_mismatch)
        source_mismatch = chain()
        source_mismatch["v3"] = [v3_export(source="sim_src_02")]
        cases.append(source_mismatch)
        target_mismatch = chain()
        target_mismatch["v3"] = [v3_export(owner="fictional_user_03")]
        cases.append(target_mismatch)
        for events in cases:
            with self.subTest(events=events):
                self.assertEqual(correlate_cross_contract_events(events), [])

    def test_correlates_password_reset_session_and_api_auth_inconsistency(self):
        incidents = correlate_cross_contract_events(recovery_chain())
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["correlation_rule_id"], "CORR-002")
        self.assertEqual(
            incidents[0]["stage_summary"],
            [
                "repeated_password_reset_requests",
                "subsequent_session_creation",
                "missing_or_invalid_authentication_with_allowed_api_access",
            ],
        )

    def test_negative_recovery_chain_requires_allowed_successful_api_access(self):
        events = recovery_chain()
        events["v3"] = [v3_api(authorization="denied")]
        self.assertEqual(correlate_cross_contract_events(events), [])
        events = recovery_chain()
        events["v1"] = events["v1"][:1]
        self.assertEqual(correlate_cross_contract_events(events), [])

    def test_one_batch_can_emit_distinct_correlated_incident_types(self):
        events = chain()
        recovery = recovery_chain()
        events["v1"].extend(recovery["v1"])
        events["v2"].extend(recovery["v2"])
        events["v3"].extend(recovery["v3"])
        incidents = correlate_cross_contract_events(events)
        self.assertEqual(
            {item["correlation_rule_id"] for item in incidents},
            {"CORR-001", "CORR-002"},
        )

    def test_rejects_malformed_or_unknown_contract_batches(self):
        with self.assertRaises(CrossContractCorrelationError):
            correlate_cross_contract_events({"v1": [{"not": "an event"}]})
        with self.assertRaises(CrossContractCorrelationError):
            correlate_cross_contract_events({"v5": []})

    def test_rejects_duplicate_event_ids_across_contracts(self):
        events = chain()
        events["v2"][0]["event_id"] = events["v1"][0]["event_id"]
        with self.assertRaises(CrossContractCorrelationError):
            correlate_cross_contract_events(events)

    def test_rejects_invalid_window_values(self):
        with self.assertRaises(CrossContractCorrelationError):
            correlate_cross_contract_events(chain(), correlation_window_seconds=True)
        with self.assertRaises(CrossContractCorrelationError):
            correlate_cross_contract_events(chain(), auth_failure_window_seconds=3601)

    def test_corr001_groups_multiple_successful_logins_into_one_incident(self):
        events = chain()
        events["v1"].append(v1(5, "login_success", second=12))
        incidents = correlate_cross_contract_events(events)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["correlation_rule_id"], "CORR-001")
        self.assertEqual(
            incidents[0]["contributing_event_ids"].count(event_id(4)), 1
        )
        self.assertNotIn(event_id(5), incidents[0]["contributing_event_ids"])
        self.assertEqual(incidents[0]["contributing_event_ids"][-3:], [
            event_id(4), event_id(10), event_id(20)
        ])

    def test_corr002_groups_multiple_sessions_after_same_resets(self):
        events = recovery_chain()
        events["v2"].append(v2_session(number=44, second=22))
        incidents = correlate_cross_contract_events(events)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["correlation_rule_id"], "CORR-002")
        self.assertIn(event_id(42), incidents[0]["contributing_event_ids"])
        self.assertNotIn(event_id(44), incidents[0]["contributing_event_ids"])

    def test_corr001_deduplicates_successes_but_preserves_distinct_downstream_actions(self):
        events = chain()
        events["v1"].append(v1(5, "login_success", second=12))
        events["v1"].append(v1(6, "login_failed", second=4))
        events["v2"].append(v2_role_change(number=11, second=11))
        events["v3"].append(v3_export(number=21, second=12))
        events["v3"].append(v3_export(number=22, second=31))
        incidents = correlate_cross_contract_events(events)
        self.assertEqual(len(incidents), 5)
        by_pair = {
            (item["contributing_event_ids"][-2], item["contributing_event_ids"][-1]): item
            for item in incidents
        }
        self.assertEqual(set(by_pair), {
            (event_id(11), event_id(20)),
            (event_id(11), event_id(21)),
            (event_id(11), event_id(22)),
            (event_id(10), event_id(20)),
            (event_id(10), event_id(22)),
        })
        expected_prefix = [event_id(1), event_id(2), event_id(3), event_id(6), event_id(4)]
        for (role_id, operation_id), incident in by_pair.items():
            self.assertEqual(
                incident["contributing_event_ids"],
                expected_prefix + [role_id, operation_id],
            )
        # The later successful login (event 5) must not create duplicate
        # incidents for downstream action pairs it can also qualify for.
        self.assertNotIn(event_id(5), {
            contributing_id for incident in incidents
            for contributing_id in incident["contributing_event_ids"]
        })
        self.assertNotIn(event_id(5), {
            event_id for incident in incidents
            for event_id in incident["contributing_event_ids"]
        })

    def test_corr002_deduplicates_sessions_for_same_api_request(self):
        events = recovery_chain()
        events["v1"].append(v1_reset(44, 3))
        events["v2"].append(v2_session(number=45, second=22))
        incidents = correlate_cross_contract_events(events)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["contributing_event_ids"], [
            event_id(40), event_id(41), event_id(44), event_id(42), event_id(43),
        ])

    def test_corr002_preserves_distinct_api_requests_for_same_reset_episode(self):
        events = recovery_chain()
        events["v3"].append(v3_api(number=46, second=31))
        incidents = correlate_cross_contract_events(events)
        self.assertEqual(len(incidents), 2)
        self.assertEqual(
            {item["contributing_event_ids"][-1] for item in incidents},
            {event_id(43), event_id(46)},
        )
        self.assertTrue(all(
            item["contributing_event_ids"][-2] == event_id(42)
            for item in incidents
        ))

    def test_corr001_auth_failure_window_includes_exact_boundary_only(self):
        events = {
            "v1": [v1(1, "login_failed", second=0), v1(2, "login_failed", second=1),
                   v1(3, "login_failed", second=2), v1(4, "login_success", second=600)],
            "v2": [v2_role_change(second=601)], "v3": [v3_export(second=602)], "v4": [],
        }
        self.assertEqual(len(correlate_cross_contract_events(events)), 1)
        events["v1"][3] = v1(4, "login_success", second=601)
        events["v2"] = [v2_role_change(second=602)]
        events["v3"] = [v3_export(second=603)]
        self.assertEqual(correlate_cross_contract_events(events), [])

    def test_corr001_correlation_window_includes_exact_terminal_boundary(self):
        events = {
            "v1": [v1(1, "login_failed", second=0), v1(2, "login_failed", second=1),
                   v1(3, "login_failed", second=2), v1(4, "login_success", second=10)],
            "v2": [v2_role_change(second=899)], "v3": [v3_export(second=900)], "v4": [],
        }
        self.assertEqual(len(correlate_cross_contract_events(events)), 1)
        events["v3"] = [v3_export(second=901)]
        self.assertEqual(correlate_cross_contract_events(events), [])

    def test_corr002_reset_window_includes_exact_boundary_only(self):
        events = {"v1": [v1_reset(40, 0), v1_reset(41, 1)],
                  "v2": [v2_session(second=600)], "v3": [v3_api(second=601)], "v4": []}
        self.assertEqual(len(correlate_cross_contract_events(events)), 1)
        events["v2"] = [v2_session(second=601)]
        events["v3"] = [v3_api(second=602)]
        self.assertEqual(correlate_cross_contract_events(events), [])

    def test_corr002_correlation_window_includes_exact_terminal_boundary(self):
        events = {"v1": [v1_reset(40, 0), v1_reset(41, 1)],
                  "v2": [v2_session(second=899)], "v3": [v3_api(second=900)], "v4": []}
        self.assertEqual(len(correlate_cross_contract_events(events, auth_failure_window_seconds=900)), 1)
        events["v3"] = [v3_api(second=901)]
        self.assertEqual(correlate_cross_contract_events(events, auth_failure_window_seconds=900), [])

    def test_deterministic_output_and_empty_batch_rejected(self):
        first = correlate_cross_contract_events(chain())
        second = correlate_cross_contract_events(chain())
        self.assertEqual(first, second)
        with self.assertRaises(CrossContractCorrelationError):
            correlate_cross_contract_events({"v1": [], "v2": [], "v3": [], "v4": []})


if __name__ == "__main__":
    unittest.main()
