"""Simple, explainable detections over validated simulated events only."""

from datetime import datetime, timedelta
from typing import Any

from app.log_parser import normalize_events
from app.log_parser import VALID_SIMULATED_SOURCE_IDS, VALID_USERNAMES
from app.rule_contract import (
    ACCOUNT_MAX_THRESHOLD,
    ACCOUNT_MAX_WINDOW_SECONDS,
    ACCOUNT_MIN_THRESHOLD,
    format_account_rule_description,
    format_auth003_description,
)
from app.time_utils import format_utc_timestamp, subtract_window_clamped


def _positive_integer(
    value: Any, name: str, *, minimum: int = 1, maximum: int | None = None,
) -> None:
    if (type(value) is not int or value < minimum
            or (maximum is not None and value > maximum)):
        bound = f" between {minimum} and {maximum}" if maximum is not None else f" at least {minimum}"
        raise ValueError(f"{name} must be an integer{bound}")


def detect_repeated_failed_logins(
    events: Any,
    threshold: int = 3,
    time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Alert for threshold failures by one username inside a rolling time window.

    All input is passed through the mandatory parser. The alert reports the highest
    qualifying count for each username in any window of the configured duration.
    """
    _positive_integer(threshold, "threshold")
    _positive_integer(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    window = timedelta(seconds=time_window_seconds)

    failures_by_user: dict[str, list[tuple[datetime, str]]] = {}
    for event in validated:
        if event["event_type"] == "login_failed":
            # Python versions before 3.11 do not all parse a trailing Z directly.
            instant = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            failures_by_user.setdefault(event["username"], []).append((instant, event["event_id"]))

    alerts = []
    for username, failures in failures_by_user.items():
        failures.sort(key=lambda failure: (failure[0], failure[1]))
        left = 0
        highest_count = 0
        contributing_ids: list[str] = []
        detection_timestamp = ""
        for right, (current, _) in enumerate(failures):
            # Evaluate only the final event at each timestamp so every event at
            # the inclusive endpoint is included, independent of event-ID order.
            if right + 1 < len(failures) and failures[right + 1][0] == current:
                continue
            while current - failures[left][0] > window:
                left += 1
            count = right - left + 1
            if count > highest_count:
                highest_count = count
                contributing_ids = [event_id for _, event_id in failures[left:right + 1]]
                detection_timestamp = format_utc_timestamp(current)
        if highest_count >= threshold:
            alerts.append({
                "rule_id": "AUTH-001",
                "rule": "repeated_failed_logins",
                "username": username,
                "count": highest_count,
                "related_event_ids": contributing_ids,
                "detection_timestamp": detection_timestamp,
                "time_window_seconds": time_window_seconds,
                "severity": "medium",
                "message": f"{highest_count} simulated failed logins for {username}",
            })
    return alerts


def detect_multiple_account_failures(
    events: Any,
    minimum_accounts: int = 3,
    time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Detect a threshold of distinct fictional accounts failing from one source.

    All events pass through the mandatory validator. One strongest qualifying
    rolling window is returned per simulated source; equal-sized windows choose
    the earliest detection timestamp. Every failed-login event in that window
    is listed, while the account threshold counts distinct normalized usernames.
    """
    _positive_integer(minimum_accounts, "minimum_accounts")
    if minimum_accounts < 3:
        raise ValueError("minimum_accounts must be at least 3")
    _positive_integer(time_window_seconds, "time_window_seconds")
    validated = normalize_events(events)
    window = timedelta(seconds=time_window_seconds)

    failures_by_source: dict[str, list[tuple[datetime, str, str]]] = {}
    for event in validated:
        if event["event_type"] == "login_failed":
            instant = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            failures_by_source.setdefault(event["simulated_source_id"], []).append(
                (instant, event["event_id"], event["username"])
            )

    alerts = []
    for source_id in sorted(failures_by_source):
        failures = sorted(failures_by_source[source_id], key=lambda item: (item[0], item[1]))
        left = 0
        best_count = 0
        best_timestamp: datetime | None = None
        best_events: list[tuple[datetime, str, str]] = []

        for right, (current, _, _) in enumerate(failures):
            while current - failures[left][0] > window:
                left += 1
            candidate = failures[left:right + 1]
            distinct_count = len({item[2] for item in candidate})
            if (
                distinct_count > best_count
                or (distinct_count == best_count and distinct_count >= minimum_accounts
                    and (best_timestamp is None or current < best_timestamp))
            ):
                best_count = distinct_count
                best_timestamp = current
                best_events = candidate

        if best_count >= minimum_accounts and best_timestamp is not None:
            window_start = subtract_window_clamped(best_timestamp, time_window_seconds)
            # Include every event at the selected timestamp, including events
            # that sort after the endpoint row because their IDs break a tie.
            best_events = [
                item for item in failures
                if window_start <= item[0] <= best_timestamp
            ]
            best_count = len({item[2] for item in best_events})
            usernames = sorted({item[2] for item in best_events})
            contributor_ids = [item[1] for item in best_events]
            timestamp = format_utc_timestamp(best_timestamp)
            description = (
                f"{best_count} distinct fictional accounts had failed logins from "
                f"simulated source {source_id} within {time_window_seconds} seconds."
            )
            alerts.append({
                "rule_id": "AUTH-002",
                "rule": "multiple_account_failures",
                "username": usernames[0],
                # Storage's existing count invariant is the number of linked IDs.
                "count": len(contributor_ids),
                "distinct_account_count": best_count,
                "related_event_ids": contributor_ids,
                "detection_timestamp": timestamp,
                "time_window_seconds": time_window_seconds,
                "severity": "medium",
                "description": description,
                "message": description,
            })
    return alerts


def _validate_login_baselines(baselines: Any) -> dict[str, Any]:
    """Validate the complete version-1 fictional baseline without echoing input."""
    if not isinstance(baselines, dict) or set(baselines) != {"version", "accounts"}:
        raise ValueError("Baseline structure is invalid")
    if type(baselines["version"]) is not int or baselines["version"] != 1:
        raise ValueError("Baseline version is unsupported")
    accounts = baselines["accounts"]
    if not isinstance(accounts, dict) or set(accounts) != set(VALID_USERNAMES):
        raise ValueError("Baseline accounts are invalid")
    validated = {}
    for username in sorted(VALID_USERNAMES):
        account = accounts[username]
        if not isinstance(account, dict) or set(account) != {
            "permitted_utc_hour_ranges", "permitted_simulated_source_ids"
        }:
            raise ValueError("Account baseline structure is invalid")
        ranges = account["permitted_utc_hour_ranges"]
        sources = account["permitted_simulated_source_ids"]
        if not isinstance(ranges, list) or not ranges:
            raise ValueError("Baseline hour ranges are invalid")
        if not isinstance(sources, list) or not sources or any(
            not isinstance(source, str) or source not in VALID_SIMULATED_SOURCE_IDS for source in sources
        ) or len(sources) != len(set(sources)):
            raise ValueError("Baseline source identifiers are invalid")
        occupied: set[int] = set()
        normalized_ranges = []
        for item in ranges:
            if not isinstance(item, dict) or set(item) != {"start_hour", "end_hour"}:
                raise ValueError("Baseline hour range structure is invalid")
            start, end = item["start_hour"], item["end_hour"]
            if (type(start) is not int or type(end) is not int or not 0 <= start <= 23
                    or not 0 <= end <= 24 or start == end):
                raise ValueError("Baseline hour range is invalid")
            hours = set(range(start, end)) if start < end else set(range(start, 24)) | set(range(0, end))
            if occupied.intersection(hours):
                raise ValueError("Baseline hour ranges overlap")
            occupied.update(hours)
            normalized_ranges.append((start, end))
        validated[username] = (normalized_ranges, frozenset(sources))
    return validated


def detect_unusual_logins(events: Any, baselines: Any) -> list[dict[str, Any]]:
    """Flag fictional successful logins outside a validated version-1 baseline.

    A deviation is an explainable difference from the supplied simulated profile,
    not evidence that an account or event is malicious.
    """
    validated_baselines = _validate_login_baselines(baselines)
    validated_events = normalize_events(events)
    alerts = []
    for event in validated_events:
        if event["event_type"] != "login_success":
            continue
        ranges, sources = validated_baselines[event["username"]]
        hour = int(event["timestamp"][11:13])
        permitted_time = any(
            start <= hour < end if start < end else hour >= start or hour < end
            for start, end in ranges
        )
        deviations = []
        if not permitted_time:
            deviations.append("outside_permitted_utc_hours")
        if event["simulated_source_id"] not in sources:
            deviations.append("unapproved_simulated_source_id")
        if not deviations:
            continue
        timestamp = event["timestamp"]
        description = format_auth003_description(event["simulated_source_id"], deviations)
        alerts.append({
            "rule_id": "AUTH-003", "rule": "unusual_logins",
            "username": event["username"], "account": event["username"],
            "observed_source_id": event["simulated_source_id"],
            "baseline_version": 1, "deviation_codes": deviations,
            "count": 1, "related_event_ids": [event["event_id"]],
            "detection_timestamp": timestamp, "time_window_seconds": 300,
            "severity": "low", "description": description, "message": description,
        })
    return sorted(alerts, key=lambda alert: (alert["detection_timestamp"], alert["related_event_ids"][0]))


def _detect_repeated_account_events(
    events: Any, event_type: str, rule_id: str, threshold: int,
    time_window_seconds: int, severity: str, rule_name: str,
) -> list[dict[str, Any]]:
    _positive_integer(threshold, "threshold", minimum=ACCOUNT_MIN_THRESHOLD, maximum=ACCOUNT_MAX_THRESHOLD)
    _positive_integer(time_window_seconds, "time_window_seconds", maximum=ACCOUNT_MAX_WINDOW_SECONDS)
    validated = normalize_events(events)
    grouped: dict[str, list[tuple[datetime, str]]] = {}
    for event in validated:
        if event["event_type"] == event_type:
            timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            grouped.setdefault(event["username"], []).append((timestamp, event["event_id"]))

    alerts = []
    window = timedelta(seconds=time_window_seconds)
    for username in sorted(grouped):
        records = sorted(grouped[username], key=lambda item: (item[0], item[1]))
        best: tuple[int, datetime, list[tuple[datetime, str]]] | None = None
        # Evaluate each distinct event timestamp as a window endpoint. This also
        # includes every same-second event regardless of its event-ID sort order.
        for endpoint in sorted({item[0] for item in records}):
            start = subtract_window_clamped(endpoint, time_window_seconds)
            contributors = [item for item in records if start <= item[0] <= endpoint]
            candidate = (len(contributors), endpoint, contributors)
            if (best is None or candidate[0] > best[0]
                    or (candidate[0] == best[0] and candidate[1] < best[1])
                    or (candidate[0] == best[0] and candidate[1] == best[1]
                        and tuple(item[1] for item in candidate[2]) < tuple(item[1] for item in best[2]))):
                best = candidate
        if best is None or best[0] < threshold:
            continue
        count, detected_at, contributors = best
        event_ids = [event_id for _, event_id in contributors]
        description = format_account_rule_description(
            rule_id, threshold, time_window_seconds, count
        )
        alerts.append({
            "rule_id": rule_id, "rule": rule_name, "username": username,
            "count": count, "threshold": threshold,
            "related_event_ids": event_ids,
            "detection_timestamp": format_utc_timestamp(detected_at),
            "time_window_seconds": time_window_seconds, "severity": severity,
            "description": description, "message": description,
        })
    return alerts


def detect_repeated_mfa_failures(
    events: Any, threshold: int = 3, time_window_seconds: int = 600,
) -> list[dict[str, Any]]:
    """Alert once per account for repeated simulated MFA failures."""
    return _detect_repeated_account_events(
        events, "mfa_failed", "ACCOUNT-001", threshold,
        time_window_seconds, "medium", "repeated_mfa_failures",
    )


def detect_repeated_password_reset_requests(
    events: Any, threshold: int = 3, time_window_seconds: int = 3600,
) -> list[dict[str, Any]]:
    """Alert once per account for repeated simulated password-reset requests."""
    return _detect_repeated_account_events(
        events, "password_reset_requested", "ACCOUNT-002", threshold,
        time_window_seconds, "low", "repeated_password_reset_requests",
    )


def detect_account_lock_after_auth_failures(
    events: Any, minimum_failures: int = 3, time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Relate each fictional lock to strictly earlier simulated auth failures.

    The timestamps establish ordering and account association only; they do not
    establish that the failures caused the lock.
    """
    _positive_integer(minimum_failures, "minimum_failures", minimum=ACCOUNT_MIN_THRESHOLD, maximum=ACCOUNT_MAX_THRESHOLD)
    _positive_integer(time_window_seconds, "time_window_seconds", maximum=ACCOUNT_MAX_WINDOW_SECONDS)
    validated = normalize_events(events)
    failures: dict[str, list[tuple[datetime, str, str]]] = {}
    locks = []
    for event in validated:
        timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        if event["event_type"] in {"login_failed", "mfa_failed"}:
            failures.setdefault(event["username"], []).append(
                (timestamp, event["event_id"], event["event_type"])
            )
        elif event["event_type"] == "account_locked":
            locks.append((timestamp, event["event_id"], event["username"]))

    window = timedelta(seconds=time_window_seconds)
    alerts = []
    for lock_time, lock_id, username in sorted(locks, key=lambda item: (item[0], item[1])):
        start = subtract_window_clamped(lock_time, time_window_seconds)
        contributors = sorted(
            (item for item in failures.get(username, []) if start <= item[0] < lock_time),
            key=lambda item: (item[0], item[1]),
        )
        if len(contributors) < minimum_failures:
            continue
        event_ids = [item[1] for item in contributors] + [lock_id]
        count = len(event_ids)
        description = format_account_rule_description(
            "ACCOUNT-003", minimum_failures, time_window_seconds, count,
            failure_count=len(contributors), lock_event_id=lock_id,
        )
        alerts.append({
            "rule_id": "ACCOUNT-003", "rule": "account_lock_after_auth_failures",
            "username": username, "count": count,
            "minimum_failures": minimum_failures,
            "failure_count": len(contributors), "lock_event_id": lock_id,
            "related_event_ids": event_ids,
            "detection_timestamp": format_utc_timestamp(lock_time),
            "time_window_seconds": time_window_seconds, "severity": "medium",
            "description": description, "message": description,
        })
    return alerts
