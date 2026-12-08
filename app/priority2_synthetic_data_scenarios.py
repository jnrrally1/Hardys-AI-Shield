"""Fixed-label synthetic scenarios for Priority 2 DATA-001 through DATA-010.

Each rule has one positive and one negative scenario. Labels are based on the
documented rule predicates and thresholds, not on detector-generated output.
"""

from datetime import datetime, timedelta, timezone

from app.priority2_evaluation import evaluate_priority2_labeled_scenarios

_BASE = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)


def _common(number, seconds=0, **fields):
    return {
        "event_id": f"SIM-{number:032x}-0001",
        "event_version": 3,
        "username": "fictional_user_01",
        "simulated_source_id": "sim_src_01",
        "timestamp": (_BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "simulated": True,
        **fields,
    }


def _data(number, seconds=0, **changes):
    fields = {
        "event_type": "data_access_observed",
        "operation_ref": f"SIMREF-dataop{number:08d}",
        "data_flow_ref": f"SIMREF-dataflow{number:08d}",
        "operation_type": "read",
        "record_category": "results",
        "record_count": 100,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "sensitivity": "normal",
    }
    fields.update(changes)
    return _common(number, seconds, **fields)


def _export(number, seconds=0, **changes):
    fields = {
        "event_type": "data_export_observed",
        "operation_ref": f"SIMREF-exportop{number:08d}",
        "data_flow_ref": "SIMREF-exportflow0001",
        "export_ref": f"SIMREF-export{number:08d}",
        "record_category": "results",
        "record_count": 100,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "export_format": "csv",
    }
    fields.update(changes)
    return _common(number, seconds, **fields)


def _timing(number, seconds=0, **changes):
    fields = {
        "event_type": "data_access_timing_observed",
        "operation_ref": f"SIMREF-timingop{number:08d}",
        "data_flow_ref": f"SIMREF-timingflow{number:08d}",
        "operation_type": "read",
        "record_category": "results",
        "record_count": 20,
        "owner_username": "fictional_user_01",
        "authorization_decision": "allowed",
        "sensitivity": "normal",
        "access_time_profile": "within_baseline",
        "time_baseline_ref": f"SIMREF-baseline{number:08d}",
    }
    fields.update(changes)
    return _common(number, seconds, **fields)


def build_priority2_data_scenarios():
    """Return 20 fixed-label scenarios covering DATA-001 through DATA-010."""
    cases = []

    # DATA-001: at least 1,000 allowed read records in 300 seconds.
    cases.append(("DATA-001",
        [_data(3000 + i, seconds=150 * i, record_count=500) for i in range(2)],
        [_data(3100, record_count=100)]))

    # DATA-002: 5,000 allowed read/download records in 600 seconds.
    # Downloads avoid overlap with DATA-001; two events stay below DATA-004's count threshold.
    cases.append(("DATA-002",
        [
            _data(3200, operation_type="download", record_count=2500),
            _data(3201, seconds=600, operation_type="download", record_count=2500),
        ],
        [_data(3300, operation_type="download", record_count=100)]))

    # DATA-003: allowed access to restricted/sensitive finance or identity data.
    cases.append(("DATA-003",
        [_data(3400, record_category="finance", sensitivity="restricted")],
        [_data(3500, record_category="results", sensitivity="restricted")]))

    # DATA-004: five allowed downloads for the same account/source/category in 300 seconds.
    cases.append(("DATA-004",
        [_data(3600 + i, seconds=75 * i, operation_type="download", record_count=10)
         for i in range(5)],
        [_data(3700, operation_type="download", record_count=10)]))

    # DATA-005: three allowed exports within the inclusive 600-second window.
    cases.append(("DATA-005",
        [_export(3800 + i, seconds=300 * i) for i in range(3)],
        [_export(3900)]))

    # DATA-006: denied update attempt; the alert does not claim a successful change.
    cases.append(("DATA-006",
        [_data(4000, operation_type="update", authorization_decision="denied")],
        [_data(4100, operation_type="update", authorization_decision="allowed")]))

    # DATA-007: five allowed deletes in 300 seconds for one account/source/category.
    cases.append(("DATA-007",
        [_data(4200 + i, seconds=75 * i, operation_type="delete")
         for i in range(5)],
        [_data(4300, operation_type="delete")]))

    # DATA-008: explicit allowed access-time profile outside a fictional baseline.
    cases.append(("DATA-008",
        [_timing(4400, access_time_profile="outside_baseline")],
        [_timing(4500, access_time_profile="within_baseline")]))

    # DATA-009: allowed read where synthetic record owner differs from actor.
    cases.append(("DATA-009",
        [_data(4600, owner_username="fictional_user_02")],
        [_data(4700, owner_username="fictional_user_01")]))

    # DATA-010: allowed read followed by allowed export on same synthetic flow/context.
    cases.append(("DATA-010",
        [
            _data(4800, data_flow_ref="SIMREF-flow-data010"),
            _export(4801, seconds=600, data_flow_ref="SIMREF-flow-data010"),
        ],
        [_data(4900)]))

    scenarios = []
    for rule_id, positive_events, negative_events in cases:
        scenarios.append({
            "scenario_id": f"{rule_id.lower()}-positive",
            "events": positive_events,
            "expected_rule_ids": [rule_id],
        })
        scenarios.append({
            "scenario_id": f"{rule_id.lower()}-negative",
            "events": negative_events,
            "expected_rule_ids": [],
        })
    return scenarios


def evaluate_priority2_data_scenarios():
    """Evaluate DATA rules; WEB and API corpus coverage is maintained separately."""
    return evaluate_priority2_labeled_scenarios(
        build_priority2_data_scenarios(),
        required_rule_ids={f"DATA-{number:03d}" for number in range(1, 11)},
    )
