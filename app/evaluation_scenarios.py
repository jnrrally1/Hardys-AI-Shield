"""Frozen fictional scenarios for the offline Stage 5.5 evaluation."""

from copy import deepcopy
from typing import Any

from app.rule_contract import format_account_rule_description, format_auth003_description

RULE_IDS = (
    "AUTH-001", "AUTH-002", "AUTH-003",
    "ACCOUNT-001", "ACCOUNT-002", "ACCOUNT-003",
)


def _event(number: int, username: str, event_type: str, source: str, timestamp: str) -> dict[str, Any]:
    # Decimal strings are valid lowercase-hex characters; this is a stable
    # 32-character ID component and does not use randomness or the simulator.
    return {
        "event_id": f"SIM-{number:032d}-0001",
        "username": username,
        "event_type": event_type,
        "simulated_source_id": source,
        "timestamp": timestamp,
        "simulated": True,
    }


def _auth001(ids: list[int], username: str, timestamp: str) -> dict[str, Any]:
    return {
        "rule_id": "AUTH-001", "rule": "repeated_failed_logins", "username": username,
        "count": len(ids), "related_event_ids": [eid for eid in map(_eid, ids)],
        "detection_timestamp": timestamp, "time_window_seconds": 300, "severity": "medium",
        "message": f"{len(ids)} simulated failed logins for {username}",
    }


def _auth002(ids: list[int], source: str, timestamp: str) -> dict[str, Any]:
    username = "fictional_user_01"
    description = (
        f"3 distinct fictional accounts had failed logins from simulated source {source} "
        "within 300 seconds."
    )
    return {
        "rule_id": "AUTH-002", "rule": "multiple_account_failures", "username": username,
        "count": len(ids), "distinct_account_count": 3,
        "related_event_ids": [_eid(number) for number in ids],
        "detection_timestamp": timestamp, "time_window_seconds": 300, "severity": "medium",
        "description": description, "message": description,
    }


def _auth003(number: int, username: str, source: str, timestamp: str, codes: list[str]) -> dict[str, Any]:
    description = format_auth003_description(source, codes)
    return {
        "rule_id": "AUTH-003", "rule": "unusual_logins", "username": username,
        "account": username, "observed_source_id": source, "baseline_version": 1,
        "deviation_codes": codes, "count": 1, "related_event_ids": [_eid(number)],
        "detection_timestamp": timestamp, "time_window_seconds": 300, "severity": "low",
        "description": description, "message": description,
    }


def _account001(ids: list[int], username: str, timestamp: str) -> dict[str, Any]:
    description = format_account_rule_description("ACCOUNT-001", 3, 600, len(ids))
    return {
        "rule_id": "ACCOUNT-001", "rule": "repeated_mfa_failures", "username": username,
        "count": len(ids), "threshold": 3, "related_event_ids": [_eid(n) for n in ids],
        "detection_timestamp": timestamp, "time_window_seconds": 600, "severity": "medium",
        "description": description, "message": description,
    }


def _account002(ids: list[int], username: str, timestamp: str) -> dict[str, Any]:
    description = format_account_rule_description("ACCOUNT-002", 3, 3600, len(ids))
    return {
        "rule_id": "ACCOUNT-002", "rule": "repeated_password_reset_requests", "username": username,
        "count": len(ids), "threshold": 3, "related_event_ids": [_eid(n) for n in ids],
        "detection_timestamp": timestamp, "time_window_seconds": 3600, "severity": "low",
        "description": description, "message": description,
    }


def _account003(failure_ids: list[int], lock_number: int, username: str, timestamp: str) -> dict[str, Any]:
    ids = [*_sorted_event_ids(failure_ids), _eid(lock_number)]
    description = format_account_rule_description(
        "ACCOUNT-003", 3, 300, len(ids), failure_count=len(failure_ids),
        lock_event_id=_eid(lock_number),
    )
    return {
        "rule_id": "ACCOUNT-003", "rule": "account_lock_after_auth_failures", "username": username,
        "count": len(ids), "minimum_failures": 3, "failure_count": len(failure_ids),
        "lock_event_id": _eid(lock_number), "related_event_ids": ids,
        "detection_timestamp": timestamp, "time_window_seconds": 300, "severity": "medium",
        "description": description, "message": description,
    }


def _eid(number: int) -> str:
    return f"SIM-{number:032d}-0001"


def _sorted_event_ids(numbers: list[int]) -> list[str]:
    # Fixture event numbers follow chronological order for this frozen catalogue.
    return [_eid(number) for number in numbers]


def _scenario(identifier: str, label: str, events: list[dict[str, Any]], *alerts: dict[str, Any]):
    expected = {rule_id: [] for rule_id in RULE_IDS}
    for alert in alerts:
        expected[alert["rule_id"]].append(alert)
    return {
        "scenario_id": identifier,
        "label": label,
        "events": events,
        "expected_alerts": expected,
    }


# All event IDs are globally unique across these 18 valid scenarios.
VALID_SCENARIOS = (
    _scenario("V01", "AUTH-001 threshold positive", [
        _event(1, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-01T09:00:00Z"),
        _event(2, "fictional_user_01", "login_failed", "sim_src_02", "2026-02-01T09:02:30Z"),
        _event(3, "fictional_user_01", "login_failed", "sim_src_03", "2026-02-01T09:05:00Z"),
    ], _auth001([1, 2, 3], "fictional_user_01", "2026-02-01T09:05:00Z")),
    _scenario("V02", "AUTH-001 below threshold", [
        _event(4, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-02T09:00:00Z"),
        _event(5, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-02T09:01:00Z"),
    ]),
    _scenario("V03", "AUTH-001 outside 300-second window", [
        _event(6, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-03T09:00:00Z"),
        _event(7, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-03T09:02:30Z"),
        _event(8, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-03T09:05:01Z"),
    ]),
    _scenario("V04", "AUTH-002 exact inclusive 300-second boundary", [
        _event(9, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-04T09:00:00Z"),
        _event(10, "fictional_user_02", "login_failed", "sim_src_01", "2026-02-04T09:02:30Z"),
        _event(11, "fictional_user_03", "login_failed", "sim_src_01", "2026-02-04T09:05:00Z"),
    ], _auth002([9, 10, 11], "sim_src_01", "2026-02-04T09:05:00Z")),
    _scenario("V05", "AUTH-002 accounts split across sources", [
        _event(12, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-05T09:00:00Z"),
        _event(13, "fictional_user_02", "login_failed", "sim_src_01", "2026-02-05T09:00:01Z"),
        _event(14, "fictional_user_03", "login_failed", "sim_src_02", "2026-02-05T09:00:02Z"),
    ]),
    _scenario("V06", "AUTH-002 two qualifying sources produce two alerts", [
        _event(15, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-06T09:00:00Z"),
        _event(16, "fictional_user_01", "login_failed", "sim_src_02", "2026-02-06T09:00:00Z"),
        _event(17, "fictional_user_02", "login_failed", "sim_src_01", "2026-02-06T09:00:00Z"),
        _event(18, "fictional_user_02", "login_failed", "sim_src_02", "2026-02-06T09:00:00Z"),
        _event(19, "fictional_user_03", "login_failed", "sim_src_01", "2026-02-06T09:00:00Z"),
        _event(20, "fictional_user_03", "login_failed", "sim_src_02", "2026-02-06T09:00:00Z"),
    ], _auth002([15, 17, 19], "sim_src_01", "2026-02-06T09:00:00Z"),
       _auth002([16, 18, 20], "sim_src_02", "2026-02-06T09:00:00Z")),
    _scenario("V07", "AUTH-003 baseline match", [
        _event(21, "fictional_user_01", "login_success", "sim_src_01", "2026-02-07T09:00:00Z"),
    ]),
    _scenario("V08", "AUTH-003 one event violates both baseline conditions", [
        _event(22, "fictional_user_01", "login_success", "sim_src_02", "2026-02-08T20:00:00Z"),
    ], _auth003(22, "fictional_user_01", "sim_src_02", "2026-02-08T20:00:00Z",
               ["outside_permitted_utc_hours", "unapproved_simulated_source_id"])),
    _scenario("V09", "AUTH-003 two deviating logins produce two alerts", [
        _event(23, "fictional_user_01", "login_success", "sim_src_01", "2026-02-09T18:00:00Z"),
        _event(24, "fictional_user_02", "login_success", "sim_src_03", "2026-02-09T10:00:00Z"),
    ], _auth003(24, "fictional_user_02", "sim_src_03", "2026-02-09T10:00:00Z",
               ["unapproved_simulated_source_id"]),
       _auth003(23, "fictional_user_01", "sim_src_01", "2026-02-09T18:00:00Z",
               ["outside_permitted_utc_hours"])),
    _scenario("V10", "ACCOUNT-001 exact inclusive 600-second boundary", [
        _event(25, "fictional_user_01", "mfa_failed", "sim_src_01", "2026-02-10T09:00:00Z"),
        _event(26, "fictional_user_01", "mfa_failed", "sim_src_02", "2026-02-10T09:05:00Z"),
        _event(27, "fictional_user_01", "mfa_failed", "sim_src_03", "2026-02-10T09:10:00Z"),
    ], _account001([25, 26, 27], "fictional_user_01", "2026-02-10T09:10:00Z")),
    _scenario("V11", "ACCOUNT-001 outside 600-second window", [
        _event(28, "fictional_user_01", "mfa_failed", "sim_src_01", "2026-02-11T09:00:00Z"),
        _event(29, "fictional_user_01", "mfa_failed", "sim_src_02", "2026-02-11T09:05:00Z"),
        _event(30, "fictional_user_01", "mfa_failed", "sim_src_03", "2026-02-11T09:10:01Z"),
    ]),
    _scenario("V12", "ACCOUNT-002 exact inclusive 3600-second boundary", [
        _event(31, "fictional_user_01", "password_reset_requested", "sim_src_01", "2026-02-12T00:00:00Z"),
        _event(32, "fictional_user_01", "password_reset_requested", "sim_src_02", "2026-02-12T00:30:00Z"),
        _event(33, "fictional_user_01", "password_reset_requested", "sim_src_03", "2026-02-12T01:00:00Z"),
    ], _account002([31, 32, 33], "fictional_user_01", "2026-02-12T01:00:00Z")),
    _scenario("V13", "ACCOUNT-002 outside 3600-second window", [
        _event(34, "fictional_user_01", "password_reset_requested", "sim_src_01", "2026-02-13T00:00:00Z"),
        _event(35, "fictional_user_01", "password_reset_requested", "sim_src_02", "2026-02-13T00:30:00Z"),
        _event(36, "fictional_user_01", "password_reset_requested", "sim_src_03", "2026-02-13T01:00:01Z"),
    ]),
    _scenario("V14", "ACCOUNT-003 inclusive lower boundary and mixed sources", [
        _event(37, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-14T00:00:00Z"),
        _event(38, "fictional_user_01", "mfa_failed", "sim_src_02", "2026-02-14T00:01:40Z"),
        _event(39, "fictional_user_01", "login_failed", "sim_src_03", "2026-02-14T00:04:59Z"),
        _event(40, "fictional_user_01", "account_locked", "sim_src_01", "2026-02-14T00:05:00Z"),
    ], _account003([37, 38, 39], 40, "fictional_user_01", "2026-02-14T00:05:00Z")),
    _scenario("V15", "ACCOUNT-003 excludes failure at lock timestamp", [
        _event(41, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-15T00:00:00Z"),
        _event(42, "fictional_user_01", "login_failed", "sim_src_02", "2026-02-15T00:01:40Z"),
        _event(43, "fictional_user_01", "mfa_failed", "sim_src_03", "2026-02-15T00:05:00Z"),
        _event(44, "fictional_user_01", "account_locked", "sim_src_01", "2026-02-15T00:05:00Z"),
    ]),
    _scenario("V16", "AUTH-001 and ACCOUNT-003 legitimate overlap", [
        _event(45, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-16T10:00:01Z"),
        _event(46, "fictional_user_01", "login_failed", "sim_src_02", "2026-02-16T10:02:30Z"),
        _event(47, "fictional_user_01", "login_failed", "sim_src_03", "2026-02-16T10:04:59Z"),
        _event(48, "fictional_user_01", "account_locked", "sim_src_01", "2026-02-16T10:05:00Z"),
    ], _auth001([45, 46, 47], "fictional_user_01", "2026-02-16T10:04:59Z"),
       _account003([45, 46, 47], 48, "fictional_user_01", "2026-02-16T10:05:00Z")),
    _scenario("V17", "ACCOUNT-001 and ACCOUNT-003 legitimate overlap", [
        _event(49, "fictional_user_01", "mfa_failed", "sim_src_01", "2026-02-17T00:05:00Z"),
        _event(50, "fictional_user_01", "mfa_failed", "sim_src_02", "2026-02-17T00:07:30Z"),
        _event(51, "fictional_user_01", "mfa_failed", "sim_src_03", "2026-02-17T00:09:59Z"),
        _event(52, "fictional_user_01", "account_locked", "sim_src_01", "2026-02-17T00:10:00Z"),
    ], _account001([49, 50, 51], "fictional_user_01", "2026-02-17T00:09:59Z"),
       _account003([49, 50, 51], 52, "fictional_user_01", "2026-02-17T00:10:00Z")),
    _scenario("V18", "ACCOUNT-003 failure just outside lower boundary", [
        _event(53, "fictional_user_01", "login_failed", "sim_src_01", "2026-02-18T23:59:59Z"),
        _event(54, "fictional_user_01", "mfa_failed", "sim_src_02", "2026-02-19T00:01:00Z"),
        _event(55, "fictional_user_01", "login_failed", "sim_src_03", "2026-02-19T00:04:59Z"),
        _event(56, "fictional_user_01", "account_locked", "sim_src_01", "2026-02-19T00:05:00Z"),
    ]),
)


def invalid_event_scenarios() -> tuple[dict[str, Any], ...]:
    """Return separate invalid batches with a qualifying prefix to detect partial work."""
    prefix = [deepcopy(event) for event in VALID_SCENARIOS[0]["events"]]
    malformed = deepcopy(prefix[-1])
    malformed.pop("simulated")
    unknown = {**deepcopy(prefix[-1]), "unexpected": "fictional"}
    non_simulated = {**deepcopy(prefix[-1]), "simulated": False}
    non_boolean_marker = {**deepcopy(prefix[-1]), "simulated": "true"}
    bad_type = {**deepcopy(prefix[-1]), "event_type": "unsupported"}
    bad_timestamp = {**deepcopy(prefix[-1]), "timestamp": "not-a-timestamp"}
    bad_source = {**deepcopy(prefix[-1]), "simulated_source_id": "sim_src_99"}
    bad_username = {**deepcopy(prefix[-1]), "username": "fictional_unknown"}
    duplicate = {**deepcopy(prefix[-1]), "event_id": prefix[0]["event_id"]}
    invalid_rows = (
        ("missing-field", malformed), ("unknown-field", unknown),
        ("not-simulated", non_simulated), ("non-boolean-marker", non_boolean_marker),
        ("invalid-event-type", bad_type), ("invalid-timestamp", bad_timestamp),
        ("invalid-source", bad_source), ("invalid-username", bad_username),
        ("non-dictionary-event", None), ("duplicate-event-id", duplicate),
    )
    return tuple({"check_id": check_id, "events": [*deepcopy(prefix[:-1]), deepcopy(bad)]}
                 for check_id, bad in invalid_rows)
