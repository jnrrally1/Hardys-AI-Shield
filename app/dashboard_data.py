"""Small dashboard workflows built on the validated app interfaces."""

import json
import os
import re
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.detections import detect_repeated_failed_logins
from app.simulator import generate_sample_events
from app.storage import (
    DEFAULT_DATABASE_PATH,
    DASHBOARD_SCHEMA_VERSION,
    DatabasePathOccupied,
    StorageError,
    create_fresh_dashboard_database,
    get_alerts,
    get_events,
    store_analysis,
    verify_dashboard_database,
)
from app.log_parser import VALID_SIMULATED_SOURCE_IDS, VALID_USERNAMES
from app.rule_contract import (
    RULE_CONTRIBUTOR_TYPES,
    RULE_MINIMUM_DISTINCT_USERNAMES,
    RULE_REQUIRED_ALTERNATIVE_EVENT_TYPES,
    RULE_REQUIRED_EVENT_TYPES,
    RULE_REQUIRES_SINGLE_SOURCE,
    RULE_REQUIRES_USERNAME_MATCH,
    ACCOUNT_RULE_SEVERITIES,
    ACCOUNT_MAX_WINDOW_SECONDS,
    parse_account_rule_description,
    valid_account_rule_numbers,
    parse_auth003_description,
    validate_auth003_alert_metadata,
)
from app.time_utils import format_utc_timestamp, subtract_window_clamped


class FreshDatabaseRequired(RuntimeError):
    """Raised when the dashboard finds an unrecognized pre-existing database."""


def dashboard_marker_path(database_path: str | Path = DEFAULT_DATABASE_PATH) -> Path:
    path = Path(database_path)
    return path.with_name(f".{path.name}.dashboard-created")


def configured_dashboard_database_path() -> Path:
    """Use the default path unless the operator explicitly selects another one."""
    environment_name = "UG_IENABLER_SHIELD_DATABASE"
    if environment_name not in os.environ:
        return DEFAULT_DATABASE_PATH
    configured = os.environ[environment_name]
    if not configured.strip():
        raise FreshDatabaseRequired("The configured local database path is empty.")
    return Path(configured).expanduser()


def prepare_dashboard_database(database_path: str | Path = DEFAULT_DATABASE_PATH) -> Path:
    """Verify the selected database read-only; never initialize it automatically."""
    path = Path(database_path)
    marker = dashboard_marker_path(path)
    sidecars = [Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
    database_exists, marker_exists = path.exists(), marker.exists()
    if not database_exists or not marker_exists:
        if any(sidecar.exists() for sidecar in sidecars):
            raise FreshDatabaseRequired(
                "SQLite sidecar files exist without a complete database identity pair; no files were changed."
            )
        raise FreshDatabaseRequired(
            "A compatible version 2 database and marker were not found; no database was created or changed. "
            "Use the explicit local setup command for a separate database path."
        )
    try:
        verify_dashboard_database(path, marker)
    except StorageError:
        raise FreshDatabaseRequired(
            "The selected database identity or version 2 schema could not be verified; no existing data was changed."
        ) from None
    return path


def create_dashboard_database_explicitly(database_path: str | Path) -> Path:
    """Create a new schema-v2 DB only when explicitly called with an unused path."""
    try:
        path = Path(database_path)
    except (TypeError, ValueError, OSError):
        raise FreshDatabaseRequired("A valid new local database path is required.") from None
    marker = dashboard_marker_path(path)
    sidecars = [Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]

    def exists_including_dangling_links(candidate: Path) -> bool:
        return candidate.exists() or candidate.is_symlink()

    if any(exists_including_dangling_links(item) for item in (path, marker, *sidecars)):
        raise FreshDatabaseRequired(
            "The requested path or a related marker/sidecar already exists; no files were changed."
        )

    database_id = str(uuid.uuid4())
    marker_descriptor = None
    marker_identity = None
    database_creation_started = False

    def remove_our_unwritten_marker() -> None:
        nonlocal marker_descriptor
        if marker_descriptor is None or marker_identity is None:
            return
        try:
            os.close(marker_descriptor)
        except OSError:
            pass
        marker_descriptor = None
        try:
            current = marker.lstat()
            if (current.st_dev, current.st_ino) == (marker_identity.st_dev, marker_identity.st_ino):
                marker.unlink()
        except OSError:
            pass

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Reserve the marker path first. A concurrent setup for the same target
        # then fails before either process can create a database there.
        marker_descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        marker_identity = os.fstat(marker_descriptor)
        if any(exists_including_dangling_links(item) for item in sidecars):
            raise StorageError(
                "A SQLite sidecar appeared during setup; no database was created."
            )
        database_creation_started = True
        create_fresh_dashboard_database(path, database_id)
        marker_data = {"database_id": database_id, "schema_version": DASHBOARD_SCHEMA_VERSION}
        with os.fdopen(marker_descriptor, "w", encoding="utf-8", newline="\n") as handle:
            marker_descriptor = None
            json.dump(marker_data, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        verify_dashboard_database(path, marker)
    except DatabasePathOccupied:
        # The database appeared after the initial check. Remove only the marker
        # file this call exclusively created, and only if its identity is intact.
        remove_our_unwritten_marker()
        raise FreshDatabaseRequired(
            "A database appeared at the requested path during setup; it was not changed."
        ) from None
    except (StorageError, OSError, ValueError):
        if not database_creation_started:
            remove_our_unwritten_marker()
        raise FreshDatabaseRequired(
            "The new database could not be completely verified. Partial files were left untouched."
        ) from None
    finally:
        if marker_descriptor is not None:
            os.close(marker_descriptor)
    return path


def load_dashboard_records(database_path: str | Path = DEFAULT_DATABASE_PATH):
    """Read persisted records through the public storage interface."""
    return get_events(database_path), get_alerts(database_path)


def generate_and_store_sample_batch(database_path: str | Path = DEFAULT_DATABASE_PATH):
    """Generate, validate, detect, and atomically persist a fictional batch."""
    events = generate_sample_events()
    alerts = detect_repeated_failed_logins(events)
    saved_alerts = store_analysis(events, alerts, database_path)
    return events, saved_alerts


def event_records_for_alert(alert: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return stored events referenced by an alert, retaining database order."""
    related_ids = set(alert.get("related_event_ids", []))
    return [event for event in events if event.get("event_id") in related_ids]


def severity_totals(alerts: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(alert.get("severity", "unknown") for alert in alerts)
    return {severity: counts.get(severity, 0) for severity in ("low", "medium", "high", "critical")}


def _canonical_utc_instant(value: Any) -> datetime | None:
    """Parse only the event contract's canonical whole-second UTC timestamp."""
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return parsed if format_utc_timestamp(parsed) == value else None


def verified_simulated_alerts(
    alerts: list[dict[str, Any]], events: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    """Return alerts whose rule-specific contributors are all stored and simulated."""
    event_by_id = {
        event.get("event_id"): event
        for event in events
        if isinstance(event, dict) and isinstance(event.get("event_id"), str)
    }
    verified = []
    excluded = 0
    valid_severities = {"low", "medium", "high", "critical"}
    for alert in alerts:
        if not isinstance(alert, dict):
            excluded += 1
            continue
        related_ids = alert.get("related_event_ids")
        username = alert.get("username")
        severity = alert.get("severity")
        rule_id = alert.get("rule_id")
        declared_distinct_count = alert.get("distinct_account_count")
        if (
            not isinstance(related_ids, (list, tuple))
            or not related_ids
            or not isinstance(username, str)
            or not username.strip()
            or not isinstance(severity, str)
            or severity.casefold() not in valid_severities
            or rule_id not in RULE_CONTRIBUTOR_TYPES
            or username not in VALID_USERNAMES
        ):
            excluded += 1
            continue
        normalized_ids = [event_id for event_id in related_ids if isinstance(event_id, str) and event_id.strip()]
        if len(normalized_ids) != len(related_ids) or len(set(normalized_ids)) != len(normalized_ids):
            excluded += 1
            continue
        normalized_username = username.strip().casefold()
        eligible = True
        related_types = set()
        related_usernames = set()
        related_sources = set()
        related_records = []
        for event_id in normalized_ids:
            event = event_by_id.get(event_id)
            marker = event.get("simulated") if event is not None else None
            is_simulated = marker is True or (type(marker) is int and marker == 1)
            if (
                event is None
                or not is_simulated
                or event.get("event_type") not in RULE_CONTRIBUTOR_TYPES[rule_id]
                or not isinstance(event.get("username"), str)
                or event["username"].strip().casefold() not in VALID_USERNAMES
                or event.get("simulated_source_id") not in VALID_SIMULATED_SOURCE_IDS
            ):
                eligible = False
                break
            related_types.add(event["event_type"])
            related_usernames.add(event["username"].strip().casefold())
            related_sources.add(event["simulated_source_id"])
            related_records.append(event)
            if RULE_REQUIRES_USERNAME_MATCH[rule_id] and event["username"].strip().casefold() != normalized_username:
                eligible = False
                break
        required_types = RULE_REQUIRED_EVENT_TYPES[rule_id]
        alternatives = RULE_REQUIRED_ALTERNATIVE_EVENT_TYPES.get(rule_id, frozenset())
        if (
            not required_types.issubset(related_types)
            or (alternatives and not (alternatives & related_types))
            or len(related_usernames) < RULE_MINIMUM_DISTINCT_USERNAMES.get(rule_id, 1)
            or (rule_id in RULE_REQUIRES_SINGLE_SOURCE and (None in related_sources or len(related_sources) != 1))
        ):
            eligible = False
        if not RULE_REQUIRES_USERNAME_MATCH[rule_id] and normalized_username not in related_usernames:
            eligible = False
        auth003_metadata = None
        if rule_id == "AUTH-003":
            parsed = parse_auth003_description(alert.get("description"))
            if parsed is None:
                eligible = False
            else:
                # Metadata is persisted in the strict description envelope because
                # schema v2 has no dedicated AUTH-003 columns.
                candidate = dict(alert)
                for field, value in parsed.items():
                    candidate.setdefault(field, value)
                try:
                    auth003_metadata = validate_auth003_alert_metadata(candidate)
                except ValueError:
                    eligible = False
                if (len(related_records) != 1 or not isinstance(alert.get("detection_timestamp"), str)
                        or alert.get("severity") != "low"):
                    eligible = False
                else:
                    linked_username = related_records[0].get("username")
                    if (not isinstance(linked_username, str)
                            or related_records[0].get("timestamp") != alert["detection_timestamp"]
                            or related_records[0].get("simulated_source_id") != parsed["observed_source_id"]
                            or linked_username.strip().casefold() != normalized_username):
                        eligible = False
        account_metadata = None
        if rule_id in ACCOUNT_RULE_SEVERITIES:
            try:
                account_metadata = parse_account_rule_description(rule_id, alert.get("description"))
            except (ValueError, OverflowError):
                account_metadata = None
            expected_severity = ACCOUNT_RULE_SEVERITIES[rule_id]
            if (account_metadata is None or alert.get("severity") != expected_severity
                    or account_metadata.get("count") != len(normalized_ids)
                    or not valid_account_rule_numbers(
                        account_metadata.get("threshold", account_metadata.get("minimum_failures")),
                        account_metadata.get("time_window_seconds"),
                    )
                    or account_metadata.get("time_window_seconds", 0) > ACCOUNT_MAX_WINDOW_SECONDS):
                eligible = False
            else:
                if "count" in alert and (type(alert["count"]) is not int or alert["count"] != account_metadata["count"]):
                    eligible = False
                if rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
                    threshold_field = "threshold"
                    expected_type = "mfa_failed" if rule_id == "ACCOUNT-001" else "password_reset_requested"
                    if ("threshold" in alert and (type(alert["threshold"]) is not int or alert["threshold"] != account_metadata["threshold"])
                            or "time_window_seconds" in alert
                            and (type(alert["time_window_seconds"]) is not int or alert["time_window_seconds"] != account_metadata["time_window_seconds"])
                            or len(related_records) != account_metadata["count"]
                            or account_metadata["count"] < account_metadata[threshold_field]
                            or any(item.get("event_type") != expected_type for item in related_records)):
                        eligible = False
                    if ("message" in alert and alert["message"] != alert.get("description")):
                        eligible = False
                    detected_at = _canonical_utc_instant(alert.get("detection_timestamp"))
                    contributor_times = [_canonical_utc_instant(item.get("timestamp")) for item in related_records]
                    if (detected_at is None or any(item is None for item in contributor_times)
                            or not related_records):
                        eligible = False
                    else:
                        lower_bound = subtract_window_clamped(
                            detected_at, account_metadata["time_window_seconds"]
                        )
                        if (any(item < lower_bound for item in contributor_times if item is not None)
                                or any(item > detected_at for item in contributor_times if item is not None)
                                or max(contributor_times) != detected_at):
                            eligible = False
                else:
                    locks = [item for item in related_records if item.get("event_type") == "account_locked"]
                    failures = [item for item in related_records
                                if item.get("event_type") in {"login_failed", "mfa_failed"}]
                    if ("minimum_failures" in alert
                            and (type(alert["minimum_failures"]) is not int or alert["minimum_failures"] != account_metadata["minimum_failures"])
                            or "failure_count" in alert
                            and (type(alert["failure_count"]) is not int or alert["failure_count"] != account_metadata["failure_count"])
                            or "lock_event_id" in alert
                            and alert["lock_event_id"] != account_metadata["lock_event_id"]
                            or "time_window_seconds" in alert
                            and (type(alert["time_window_seconds"]) is not int or alert["time_window_seconds"] != account_metadata["time_window_seconds"])
                            or len(locks) != 1 or len(failures) != account_metadata["failure_count"]
                            or len(failures) < account_metadata["minimum_failures"]
                            or len(related_records) != account_metadata["count"]
                            or locks[0].get("event_id") != account_metadata["lock_event_id"]
                            or ("message" in alert and alert["message"] != alert.get("description"))):
                        eligible = False
                    lock_time = _canonical_utc_instant(locks[0].get("timestamp")) if len(locks) == 1 else None
                    detected_at = _canonical_utc_instant(alert.get("detection_timestamp"))
                    failure_times = [_canonical_utc_instant(item.get("timestamp")) for item in failures]
                    if (lock_time is None or detected_at is None or lock_time != detected_at
                            or any(item is None for item in failure_times)):
                        eligible = False
                    elif lock_time is not None:
                        lower_bound = subtract_window_clamped(
                            lock_time, account_metadata["time_window_seconds"]
                        )
                        if any(item is None or not lower_bound <= item < lock_time for item in failure_times):
                            eligible = False
        if declared_distinct_count is not None and (
            type(declared_distinct_count) is not int
            or declared_distinct_count != len(related_usernames)
        ):
            eligible = False
        if eligible:
            verified_alert = dict(alert)
            if rule_id == "AUTH-002":
                verified_alert["distinct_account_count"] = len(related_usernames)
            if rule_id == "AUTH-003" and auth003_metadata is not None:
                verified_alert.update(auth003_metadata)
            if rule_id in ACCOUNT_RULE_SEVERITIES and account_metadata is not None:
                verified_alert.update(account_metadata)
            verified.append(verified_alert)
        else:
            excluded += 1
    return verified, excluded


def daily_activity(
    events: list[dict[str, Any]], alerts: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], int]:
    """Aggregate valid timezone-aware timestamps by UTC day and count skipped rows."""
    counts: dict[str, dict[str, int]] = {}
    skipped = 0
    for kind, records, field in (
        ("events", events, "timestamp"),
        ("alerts", alerts, "detection_timestamp"),
    ):
        for record in records:
            if not isinstance(record, dict):
                skipped += 1
                continue
            value = record.get(field)
            if not isinstance(value, str):
                skipped += 1
                continue
            try:
                instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if instant.utcoffset() is None:
                    skipped += 1
                    continue
                day = instant.astimezone(timezone.utc).date().isoformat()
            except (ValueError, OverflowError, OSError):
                skipped += 1
                continue
            counts.setdefault(day, {"events": 0, "alerts": 0})[kind] += 1
    rows = [
        {"date": day, "events": counts[day]["events"], "alerts": counts[day]["alerts"]}
        for day in sorted(counts)
    ]
    return rows, skipped
