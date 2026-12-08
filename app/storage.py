"""Offline SQLite storage for validated fictional events and generated alerts."""

import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.log_parser import (
    VALID_EVENT_TYPES,
    VALID_SIMULATED_SOURCE_IDS,
    VALID_USERNAMES,
    normalize_events,
)
from app.rule_contract import (
    ACCOUNT_RULE_SEVERITIES,
    RULE_CONTRIBUTOR_TYPES,
    RULE_MINIMUM_DISTINCT_USERNAMES,
    RULE_REQUIRED_ALTERNATIVE_EVENT_TYPES,
    RULE_REQUIRED_EVENT_TYPES,
    RULE_REQUIRES_SINGLE_SOURCE,
    RULE_REQUIRES_USERNAME_MATCH,
    ACCOUNT_MAX_WINDOW_SECONDS,
    parse_account_rule_description,
    valid_account_rule_numbers,
    validate_auth003_alert_metadata,
)
from app.time_utils import format_utc_timestamp, subtract_window_clamped

DEFAULT_DATABASE_PATH = Path(__file__).resolve().parent.parent / "data" / "shield.db"
VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
DASHBOARD_SCHEMA_VERSION = 2

# These complete table definitions are the schema contract. Runtime verification
# compares SQLite's stored CREATE TABLE statements against them exactly after
# normalizing insignificant whitespace; partial fragments are not proof.
EXPECTED_TABLE_DEFINITIONS = {
    "security_events": """CREATE TABLE security_events (
        event_id TEXT NOT NULL PRIMARY KEY CHECK (length(trim(event_id)) > 0),
        username TEXT NOT NULL CHECK (username IN ('fictional_user_01', 'fictional_user_02', 'fictional_user_03', 'fictional_user_04', 'fictional_user_05')),
        event_type TEXT NOT NULL CHECK (event_type IN ('login_failed', 'login_success', 'mfa_failed', 'password_reset_requested', 'account_locked')),
        simulated_source_id TEXT NOT NULL CHECK (simulated_source_id IN ('sim_src_01', 'sim_src_02', 'sim_src_03')),
        timestamp TEXT NOT NULL CHECK (length(timestamp) = 20 AND substr(timestamp, 11, 1) = 'T' AND substr(timestamp, -1) = 'Z' AND strftime('%Y-%m-%dT%H:%M:%SZ', timestamp) IS NOT NULL AND strftime('%Y-%m-%dT%H:%M:%SZ', timestamp) = timestamp),
        simulated INTEGER NOT NULL CHECK (simulated = 1)
    )""",
    "alerts": """CREATE TABLE alerts (
        alert_id TEXT NOT NULL PRIMARY KEY CHECK (length(trim(alert_id)) > 0),
        username TEXT NOT NULL CHECK (username IN ('fictional_user_01', 'fictional_user_02', 'fictional_user_03', 'fictional_user_04', 'fictional_user_05')),
        rule_id TEXT NOT NULL CHECK (rule_id IN ('AUTH-001', 'AUTH-002', 'AUTH-003', 'ACCOUNT-001', 'ACCOUNT-002', 'ACCOUNT-003')),
        severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
        description TEXT NOT NULL CHECK (length(trim(description)) > 0),
        detection_timestamp TEXT NOT NULL CHECK (length(detection_timestamp) = 20 AND substr(detection_timestamp, 11, 1) = 'T' AND substr(detection_timestamp, -1) = 'Z' AND strftime('%Y-%m-%dT%H:%M:%SZ', detection_timestamp) IS NOT NULL AND strftime('%Y-%m-%dT%H:%M:%SZ', detection_timestamp) = detection_timestamp),
        related_event_ids TEXT NOT NULL CHECK (length(related_event_ids) > 2)
    )""",
    "alert_events": """CREATE TABLE alert_events (
        alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
        event_id TEXT NOT NULL REFERENCES security_events(event_id) ON DELETE RESTRICT,
        PRIMARY KEY (alert_id, event_id)
    )""",
    "dashboard_metadata": """CREATE TABLE dashboard_metadata (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        database_id TEXT NOT NULL CHECK (length(trim(database_id)) > 0),
        schema_version INTEGER NOT NULL CHECK (schema_version > 0)
    )""",
}


def _canonical_sql(statement: str) -> str:
    """Normalize whitespace only; preserve case-sensitive SQL string literals."""
    return " ".join(statement.split())


class StorageError(RuntimeError):
    """A database operation failed; implementation details are not exposed."""


class DatabasePathOccupied(StorageError):
    """An exclusive database creation found a file at the target path."""


def _ensure_schema(connection: sqlite3.Connection) -> None:
    """Create tables and relationship constraints, inside the caller's transaction."""
    for definition in EXPECTED_TABLE_DEFINITIONS.values():
        connection.execute(definition.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1))


def _coerce_database_path(database_path: str | Path | None = None) -> Path:
    if database_path is None:
        return DEFAULT_DATABASE_PATH
    if not isinstance(database_path, (str, Path)):
        raise StorageError("Invalid local database path")
    if isinstance(database_path, str) and not database_path.strip():
        raise StorageError("Invalid local database path")
    try:
        return Path(database_path)
    except (TypeError, ValueError, OSError):
        raise StorageError("Invalid local database path") from None


def _connect(database_path: str | Path | None = None) -> sqlite3.Connection:
    """Open a local database and enable foreign keys on every connection."""
    path = _coerce_database_path(database_path)

    connection = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        enabled = connection.execute("PRAGMA foreign_keys").fetchone()[0]
        if enabled != 1:
            raise sqlite3.DatabaseError("Foreign key enforcement unavailable")
        return connection
    except (OSError, sqlite3.Error, TypeError, ValueError):
        if connection is not None:
            connection.close()
        raise StorageError("Could not open the local database") from None


def create_fresh_dashboard_database(
    database_path: str | Path,
    database_id: str,
) -> None:
    """Exclusively create a new dashboard database and store its identity.

    Existing paths are never opened or modified by this initializer. If creation
    fails after the exclusive file creation, the incomplete file is left in place
    for explicit user recovery rather than silently removed.
    """
    path = _coerce_database_path(database_path)
    try:
        parsed_id = uuid.UUID(database_id)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Database identity must be a UUID") from None
    if str(parsed_id) != database_id:
        raise ValueError("Database identity must use canonical UUID format")

    connection = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(descriptor)
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise sqlite3.DatabaseError("Foreign key enforcement unavailable")
        with connection:
            _ensure_schema(connection)
            connection.execute(
                "INSERT INTO dashboard_metadata (singleton, database_id, schema_version) VALUES (?, ?, ?)",
                (1, database_id, DASHBOARD_SCHEMA_VERSION),
            )
    except FileExistsError:
        raise DatabasePathOccupied("A database already exists at the requested path") from None
    except (OSError, sqlite3.Error, TypeError, ValueError):
        raise StorageError("Could not create a fresh local database") from None
    finally:
        if connection is not None:
            connection.close()


def verify_dashboard_database(
    database_path: str | Path,
    marker_path: str | Path,
) -> None:
    """Read-only verify marker identity, database identity, and required schema."""
    path = _coerce_database_path(database_path)
    marker = _coerce_database_path(marker_path)
    connection = None
    try:
        if not path.is_file() or path.is_symlink() or not marker.is_file() or marker.is_symlink():
            raise ValueError("Required database files are missing or invalid")
        if marker.stat().st_size > 4096:
            raise ValueError("Database marker is malformed")
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        if not isinstance(marker_data, dict):
            raise ValueError("Database marker is malformed")
        marker_id = marker_data.get("database_id")
        marker_version = marker_data.get("schema_version")
        parsed_id = uuid.UUID(marker_id) if isinstance(marker_id, str) else None
        if (
            parsed_id is None
            or str(parsed_id) != marker_id
            or type(marker_version) is not int
            or marker_version != DASHBOARD_SCHEMA_VERSION
        ):
            raise ValueError("Database marker is malformed")

        # mode=ro prevents SQLite from creating, migrating, or journaling the file.
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        connection.execute("PRAGMA query_only = ON")
        check = connection.execute("PRAGMA quick_check").fetchone()
        if check is None or check[0] != "ok":
            raise ValueError("Database integrity check failed")

        expected_columns = {
            "security_events": (
                ("event_id", "TEXT", 1, 1), ("username", "TEXT", 1, 0),
                ("event_type", "TEXT", 1, 0), ("simulated_source_id", "TEXT", 1, 0),
                ("timestamp", "TEXT", 1, 0), ("simulated", "INTEGER", 1, 0),
            ),
            "alerts": (
                ("alert_id", "TEXT", 1, 1), ("username", "TEXT", 1, 0),
                ("rule_id", "TEXT", 1, 0), ("severity", "TEXT", 1, 0),
                ("description", "TEXT", 1, 0), ("detection_timestamp", "TEXT", 1, 0),
                ("related_event_ids", "TEXT", 1, 0),
            ),
            "alert_events": (
                ("alert_id", "TEXT", 1, 1), ("event_id", "TEXT", 1, 2),
            ),
            "dashboard_metadata": (
                ("singleton", "INTEGER", 0, 1), ("database_id", "TEXT", 1, 0),
                ("schema_version", "INTEGER", 1, 0),
            ),
        }
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = ?", ("table",)
            )
        }
        if not set(expected_columns).issubset(tables):
            raise ValueError("Required schema is missing")
        for table, expected in expected_columns.items():
            table_info = connection.execute(f"PRAGMA table_info({table})").fetchall()
            actual_columns = tuple(
                (row[1], row[2].upper(), row[3], row[5]) for row in table_info
            )
            if actual_columns != expected:
                raise ValueError("Required schema columns or keys do not match")
            definition = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = ? AND name = ?", ("table", table)
            ).fetchone()
            actual_sql = definition[0] if definition and definition[0] else ""
            if _canonical_sql(actual_sql) != _canonical_sql(EXPECTED_TABLE_DEFINITIONS[table]):
                raise ValueError("Stored table constraints do not match the version 2 schema")

        # Triggers can change table behavior without changing its CREATE TABLE
        # definition, so reject triggers attached to protected schema tables.
        trigger = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = ? AND tbl_name IN (?, ?, ?, ?) LIMIT 1",
            ("trigger", *EXPECTED_TABLE_DEFINITIONS.keys()),
        ).fetchone()
        if trigger is not None:
            raise ValueError("Unexpected schema trigger is present")
        expected_foreign_keys = {
            ("alerts", "alert_id", "alert_id", "NO ACTION", "CASCADE"),
            ("security_events", "event_id", "event_id", "NO ACTION", "RESTRICT"),
        }
        actual_foreign_keys = {
            (row[2], row[3], row[4], row[5].upper(), row[6].upper())
            for row in connection.execute("PRAGMA foreign_key_list(alert_events)")
        }
        if actual_foreign_keys != expected_foreign_keys:
            raise ValueError("Required event relationship constraints are missing")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("Database relationships are inconsistent")

        metadata = connection.execute(
            "SELECT database_id, schema_version FROM dashboard_metadata WHERE singleton = ?", (1,)
        ).fetchone()
        if (
            metadata is None
            or metadata[1] != DASHBOARD_SCHEMA_VERSION
            or not isinstance(metadata[0], str)
            or not secrets.compare_digest(metadata[0], marker_id)
        ):
            raise ValueError("Database identity does not match its marker")
    except (OSError, sqlite3.Error, TypeError, ValueError, json.JSONDecodeError):
        raise StorageError("The dashboard database identity or schema could not be verified") from None
    finally:
        if connection is not None:
            connection.close()


def initialize_database(database_path: str | Path | None = None) -> None:
    """Create the local schema; the default is project_root/data/shield.db."""
    connection = _connect(database_path)
    try:
        with connection:
            _ensure_schema(connection)
    except sqlite3.Error:
        raise StorageError("Could not initialize the local database") from None
    finally:
        connection.close()


def _positive_window(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("time_window_seconds must be a positive integer")
    return value


def _prepare_alert(
    alert: Any,
    fallback_event_ids: list[str] | tuple[str, ...] | None = None,
    default_window_seconds: int = 300,
) -> dict[str, Any]:
    """Shared alert validation and normalization for every public write path."""
    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary")
    username, severity = alert.get("username"), alert.get("severity")
    rule_id = alert.get("rule_id")
    description = alert.get("description", alert.get("message"))
    if not isinstance(username, str) or username.strip().casefold() not in VALID_USERNAMES:
        raise ValueError("Alert username must be a documented fictional test account")
    username = username.strip().casefold()
    if not isinstance(rule_id, str) or rule_id not in RULE_CONTRIBUTOR_TYPES:
        raise ValueError("Alert rule ID is not recognized")
    if not isinstance(severity, str) or severity.strip().casefold() not in VALID_SEVERITIES:
        raise ValueError("Alert severity is invalid")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("Alert description must be non-empty")

    alert_id = alert.get("alert_id")
    if alert_id is None:
        alert_id = str(uuid.uuid4())
    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Alert ID is invalid")

    stamp = alert.get("detection_timestamp")
    if stamp is None:
        stamp = datetime.now(timezone.utc).isoformat()
    if not isinstance(stamp, str) or not stamp.strip():
        raise ValueError("Alert timestamp is invalid")
    try:
        detected_at = datetime.fromisoformat(stamp.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Alert timestamp must be valid ISO 8601") from None
    if detected_at.utcoffset() is None:
        raise ValueError("Alert timestamp must include timezone information")
    detected_at = detected_at.astimezone(timezone.utc)

    window = _positive_window(alert.get("time_window_seconds", default_window_seconds))
    event_ids = alert.get("related_event_ids", fallback_event_ids)
    if not isinstance(event_ids, (list, tuple)) or not event_ids:
        raise ValueError("Alert must include related failed-login event IDs")
    normalized_ids = []
    for event_id in event_ids:
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Alert contains an invalid related event ID")
        normalized_ids.append(event_id.strip())
    if len(set(normalized_ids)) != len(normalized_ids):
        raise ValueError("Alert contains duplicate related event IDs")

    auth003_metadata = None
    canonical_timestamp = format_utc_timestamp(detected_at)
    if rule_id == "AUTH-003":
        if len(normalized_ids) != 1:
            raise ValueError("AUTH-003 must reference exactly one successful login")
        if stamp.strip() != canonical_timestamp:
            raise ValueError("AUTH-003 timestamp must use the linked event's canonical UTC timestamp")
        auth003_metadata = validate_auth003_alert_metadata({
            **alert, "username": username, "severity": severity.strip().casefold(),
            "description": description.strip(),
        })

    count = alert.get("count")
    if count is not None and (
        isinstance(count, bool) or not isinstance(count, int) or count <= 0
        or count != len(normalized_ids)
    ):
        raise ValueError("Alert count does not match its related events")

    distinct_account_count = alert.get("distinct_account_count")
    if distinct_account_count is not None and (
        isinstance(distinct_account_count, bool)
        or not isinstance(distinct_account_count, int)
        or distinct_account_count <= 0
    ):
        raise ValueError("Alert distinct-account count is invalid")

    account_rule_metadata = None
    if rule_id in ACCOUNT_RULE_SEVERITIES:
        if severity.strip().casefold() != ACCOUNT_RULE_SEVERITIES[rule_id]:
            raise ValueError("Account rule severity is invalid")
        if "time_window_seconds" not in alert or count is None:
            raise ValueError("Account rule window and count metadata are required")
        try:
            account_rule_metadata = parse_account_rule_description(rule_id, description.strip())
        except (ValueError, OverflowError):
            account_rule_metadata = None
        if account_rule_metadata is None:
            raise ValueError("Account rule description metadata is invalid")
        if not valid_account_rule_numbers(
            account_rule_metadata.get("threshold", account_rule_metadata.get("minimum_failures")),
            window,
        ) or window > ACCOUNT_MAX_WINDOW_SECONDS:
            raise ValueError("Account rule numeric settings are outside the supported range")
        if (account_rule_metadata["count"] != count
                or account_rule_metadata["time_window_seconds"] != window):
            raise ValueError("Account rule description metadata is inconsistent")
        if rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
            threshold = alert.get("threshold")
            if (type(threshold) is not int or threshold != account_rule_metadata["threshold"]
                    or count < threshold):
                raise ValueError("Account rule threshold metadata is inconsistent")
        else:
            minimum = alert.get("minimum_failures")
            failures = alert.get("failure_count")
            lock_id = alert.get("lock_event_id")
            if (type(minimum) is not int or minimum != account_rule_metadata["minimum_failures"]
                    or type(failures) is not int or failures != account_rule_metadata["failure_count"]
                    or not isinstance(lock_id, str) or lock_id != account_rule_metadata["lock_event_id"]):
                raise ValueError("Account lock metadata is inconsistent")
        if "message" in alert and alert["message"] != description:
            raise ValueError("Account rule message and description do not match")

    return {
        "alert_id": alert_id.strip(),
        "username": username,
        "rule_id": rule_id,
        "severity": severity.strip().casefold(),
        "description": description.strip(),
        "detection_timestamp": format_utc_timestamp(detected_at),
        "related_event_ids": normalized_ids,
        "time_window_seconds": window,
        "count": count,
        "distinct_account_count": distinct_account_count,
        "auth003_metadata": auth003_metadata,
        "account_rule_metadata": account_rule_metadata,
    }


def _validate_relationships(connection: sqlite3.Connection, records: list[dict[str, Any]]) -> None:
    """Enforce each stable rule's allowed contributor types and relationship policy."""
    for record in records:
        detected_at = datetime.fromisoformat(record["detection_timestamp"])
        earliest = subtract_window_clamped(detected_at, record["time_window_seconds"])
        rule_id = record["rule_id"]
        event_types: set[str] = set()
        usernames: set[str] = set()
        source_ids: set[str] = set()
        related_rows = []
        for event_id in record["related_event_ids"]:
            row = connection.execute(
                "SELECT event_id, username, event_type, simulated_source_id, timestamp, simulated "
                "FROM security_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if row is None:
                raise ValueError("Alert references an event that is not stored")
            event_time = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if (
                row["event_type"] not in RULE_CONTRIBUTOR_TYPES[rule_id]
                or row["simulated"] != 1
                or event_time < earliest
                or event_time > detected_at
            ):
                raise ValueError("Alert event relationship does not match its detection window")
            event_types.add(row["event_type"])
            usernames.add(row["username"])
            source_ids.add(row["simulated_source_id"])
            related_rows.append(row)
            if RULE_REQUIRES_USERNAME_MATCH[rule_id] and row["username"] != record["username"]:
                raise ValueError("Alert event relationship does not match the fictional account")

        required_types = RULE_REQUIRED_EVENT_TYPES[rule_id]
        alternatives = RULE_REQUIRED_ALTERNATIVE_EVENT_TYPES.get(rule_id, frozenset())
        if (
            not required_types.issubset(event_types)
            or (alternatives and not alternatives.intersection(event_types))
            or len(usernames) < RULE_MINIMUM_DISTINCT_USERNAMES.get(rule_id, 1)
            or (rule_id in RULE_REQUIRES_SINGLE_SOURCE and (None in source_ids or len(source_ids) != 1))
        ):
            raise ValueError("Alert is missing required rule contributors")
        if (
            record.get("distinct_account_count") is not None
            and record["distinct_account_count"] != len(usernames)
        ):
            raise ValueError("Alert distinct-account count does not match its contributors")
        if not RULE_REQUIRES_USERNAME_MATCH[rule_id] and record["username"] not in usernames:
            raise ValueError("Alert account must be one of the related fictional accounts")
        if rule_id == "AUTH-003":
            if (len(related_rows) != 1 or record.get("count") != 1
                    or record["severity"] != "low"):
                raise ValueError("AUTH-003 alert cardinality or severity is invalid")
            linked = related_rows[0]
            metadata = record.get("auth003_metadata")
            if (metadata is None
                    or linked["event_type"] != "login_success"
                    or linked["username"] != record["username"]
                    or linked["simulated_source_id"] != metadata["observed_source_id"]
                    or linked["timestamp"] != record["detection_timestamp"]):
                raise ValueError("AUTH-003 alert metadata does not match its event")
        if rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
            metadata = record.get("account_rule_metadata")
            expected_type = "mfa_failed" if rule_id == "ACCOUNT-001" else "password_reset_requested"
            if (metadata is None or len(related_rows) != record["count"]
                    or record["count"] < metadata["threshold"]
                    or any(row["event_type"] != expected_type for row in related_rows)
                    or max(row["timestamp"] for row in related_rows) != record["detection_timestamp"]):
                raise ValueError("Repeated account event alert does not match its contributors")
        if rule_id == "ACCOUNT-003":
            metadata = record.get("account_rule_metadata")
            lock_rows = [row for row in related_rows if row["event_type"] == "account_locked"]
            failures = [row for row in related_rows if row["event_type"] in {"login_failed", "mfa_failed"}]
            if (metadata is None or len(related_rows) != record["count"] or len(lock_rows) != 1
                    or lock_rows[0]["event_id"] != metadata["lock_event_id"]
                    or lock_rows[0]["timestamp"] != record["detection_timestamp"]
                    or len(failures) != metadata["failure_count"]
                    or len(failures) < metadata["minimum_failures"]):
                raise ValueError("Account lock alert does not match its contributors")
            lock_time = datetime.fromisoformat(lock_rows[0]["timestamp"].replace("Z", "+00:00"))
            lower_bound = subtract_window_clamped(lock_time, metadata["time_window_seconds"])
            if any(not lower_bound <= datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")) < lock_time
                   for row in failures):
                raise ValueError("Account lock failures must precede the lock within its window")


def insert_events(events: Any, database_path: str | Path | None = None) -> None:
    """Validate and atomically insert a batch of simulated events."""
    normalized = normalize_events(events)
    connection = _connect(database_path)
    try:
        with connection:
            _ensure_schema(connection)
            connection.executemany(
                "INSERT INTO security_events (event_id, username, event_type, simulated_source_id, timestamp, simulated) VALUES (?, ?, ?, ?, ?, ?)",
                [(e["event_id"], e["username"], e["event_type"], e["simulated_source_id"], e["timestamp"], 1) for e in normalized],
            )
    except sqlite3.IntegrityError:
        raise StorageError("One or more event records conflict with stored data") from None
    except sqlite3.Error:
        raise StorageError("Could not store simulated events") from None
    finally:
        connection.close()


def get_events(database_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return locally stored simulated events in insertion order."""
    connection = _connect(database_path)
    try:
        _ensure_schema(connection)
        rows = connection.execute(
            "SELECT event_id, username, event_type, simulated_source_id, timestamp, simulated FROM security_events ORDER BY rowid"
        ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error:
        raise StorageError("Could not retrieve simulated events") from None
    finally:
        connection.close()


def _insert_alert_records(connection: sqlite3.Connection, records: list[dict[str, Any]]) -> None:
    _validate_relationships(connection, records)
    connection.executemany(
        "INSERT INTO alerts (alert_id, username, rule_id, severity, description, detection_timestamp, related_event_ids) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(r["alert_id"], r["username"], r["rule_id"], r["severity"], r["description"], r["detection_timestamp"], json.dumps(r["related_event_ids"])) for r in records],
    )
    connection.executemany(
        "INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)",
        [(r["alert_id"], event_id) for r in records for event_id in r["related_event_ids"]],
    )


def insert_alerts(
    alerts: Any,
    database_path: str | Path | None = None,
    related_event_ids: dict[str, list[str]] | None = None,
    time_window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Validate and atomically insert alerts linked to stored contributing events."""
    window = _positive_window(time_window_seconds)
    if not isinstance(alerts, (list, tuple)):
        raise ValueError("Alerts must be a list or tuple")
    related_event_ids = related_event_ids or {}
    prepared = []
    for alert in alerts:
        fallback = None
        if isinstance(alert, dict) and isinstance(alert.get("username"), str):
            fallback = related_event_ids.get(alert["username"].strip().casefold())
        prepared.append(_prepare_alert(alert, fallback, window))
    if len({r["alert_id"] for r in prepared}) != len(prepared):
        raise ValueError("Duplicate alert IDs are not accepted")

    connection = _connect(database_path)
    try:
        with connection:
            _ensure_schema(connection)
            _insert_alert_records(connection, prepared)
        return prepared
    except ValueError:
        raise
    except sqlite3.IntegrityError:
        raise StorageError("One or more alert records conflict with stored data") from None
    except sqlite3.Error:
        raise StorageError("Could not store generated alerts") from None
    finally:
        connection.close()


def get_alerts(database_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return alerts with related event IDs read from the normalized join table."""
    connection = _connect(database_path)
    try:
        _ensure_schema(connection)
        rows = connection.execute(
            "SELECT alert_id, username, rule_id, severity, description, detection_timestamp FROM alerts ORDER BY rowid"
        ).fetchall()
        records = []
        for row in rows:
            record = dict(row)
            linked_events = connection.execute(
                "SELECT ae.event_id, se.username FROM alert_events AS ae "
                "LEFT JOIN security_events AS se ON se.event_id = ae.event_id "
                "WHERE ae.alert_id = ? ORDER BY ae.rowid",
                (record["alert_id"],),
            ).fetchall()
            record["related_event_ids"] = [item[0] for item in linked_events]
            record["distinct_account_count"] = len(
                {item[1] for item in linked_events if isinstance(item[1], str)}
            )
            records.append(record)
        return records
    except sqlite3.Error:
        raise StorageError("Could not retrieve generated alerts") from None
    finally:
        connection.close()


def store_analysis(
    events: Any,
    alerts: Any,
    database_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Atomically store validated events, alerts, and their relationships."""
    normalized = normalize_events(events)
    if not isinstance(alerts, (list, tuple)):
        raise ValueError("Alerts must be a list or tuple")
    normalized_by_id = {event["event_id"]: event for event in normalized}
    prepared = []
    for alert in alerts:
        base = _prepare_alert(alert, default_window_seconds=300)
        # Detection alerts carry IDs and timestamp for the exact window selected by the rule.
        for event_id in base["related_event_ids"]:
            if event_id not in normalized_by_id:
                raise ValueError("Alert references an event outside this analysis batch")
        prepared.append(base)
    if len({r["alert_id"] for r in prepared}) != len(prepared):
        raise ValueError("Duplicate alert IDs are not accepted")

    connection = _connect(database_path)
    try:
        with connection:
            _ensure_schema(connection)
            connection.executemany(
                "INSERT INTO security_events (event_id, username, event_type, simulated_source_id, timestamp, simulated) VALUES (?, ?, ?, ?, ?, 1)",
                [(e["event_id"], e["username"], e["event_type"], e["simulated_source_id"], e["timestamp"]) for e in normalized],
            )
            _insert_alert_records(connection, prepared)
        return prepared
    except ValueError:
        raise
    except sqlite3.IntegrityError:
        raise StorageError("Analysis records conflict with stored data") from None
    except sqlite3.Error:
        raise StorageError("Could not store analysis results") from None
    finally:
        connection.close()
