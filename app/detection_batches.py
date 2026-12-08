"""Isolated schema-v3 detection-batch primitives.

This module never selects the dashboard's default database. Every database
operation requires an explicit path and uses a separate batch-store marker.
"""

import hashlib
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.log_parser import normalize_events
from app.storage import EXPECTED_TABLE_DEFINITIONS, StorageError, _canonical_sql, _prepare_alert, _insert_alert_records
from app.time_utils import format_utc_timestamp

BATCH_SCHEMA_VERSION = 3
BATCH_CONTRACT_VERSION = 1
CANONICALIZATION_VERSION = "sim-event-batch-json-v1"
DIGEST_ALGORITHM = "sha256"
DIGEST_DOMAIN = "ug-ienabler-ai-shield/detection-event-batch"
EVENT_FIELDS = (
    "event_id",
    "username",
    "event_type",
    "simulated_source_id",
    "timestamp",
    "simulated",
)
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\\Z")


class BatchStoreError(StorageError):
    """A batch-store operation failed without exposing local implementation details."""


class BatchDatabasePathOccupied(BatchStoreError):
    """The requested database, marker, or SQLite sidecar already exists."""


BATCH_TABLE_DEFINITIONS = {
    "detection_batches": """CREATE TABLE detection_batches (
        batch_id TEXT NOT NULL PRIMARY KEY
            CHECK (length(batch_id) = 36 AND lower(batch_id) = batch_id),
        batch_contract_version INTEGER NOT NULL CHECK (batch_contract_version = 1),
        canonicalization_version TEXT NOT NULL
            CHECK (canonicalization_version = 'sim-event-batch-json-v1'),
        created_at TEXT NOT NULL
            CHECK (length(created_at) = 20 AND substr(created_at, 11, 1) = 'T'
                AND substr(created_at, -1) = 'Z'
                AND strftime('%Y-%m-%dT%H:%M:%SZ', created_at) IS NOT NULL
                AND strftime('%Y-%m-%dT%H:%M:%SZ', created_at) = created_at),
        event_count INTEGER NOT NULL CHECK (event_count >= 0),
        alert_count INTEGER NOT NULL CHECK (alert_count >= 0),
        event_digest_algorithm TEXT NOT NULL CHECK (event_digest_algorithm = 'sha256'),
        event_digest TEXT NOT NULL
            CHECK (length(event_digest) = 64 AND event_digest NOT GLOB '*[^0-9a-f]*'),
        simulated_only INTEGER NOT NULL CHECK (simulated_only = 1),
        state TEXT NOT NULL CHECK (state IN ('writing', 'finalized'))
    )""",
    "detection_batch_events": """CREATE TABLE detection_batch_events (
        batch_id TEXT NOT NULL REFERENCES detection_batches(batch_id) ON DELETE RESTRICT,
        event_id TEXT NOT NULL UNIQUE REFERENCES security_events(event_id) ON DELETE RESTRICT,
        ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
        PRIMARY KEY (batch_id, event_id),
        UNIQUE (batch_id, ordinal)
    )""",
    "detection_batch_alerts": """CREATE TABLE detection_batch_alerts (
        batch_id TEXT NOT NULL REFERENCES detection_batches(batch_id) ON DELETE RESTRICT,
        alert_id TEXT NOT NULL UNIQUE REFERENCES alerts(alert_id) ON DELETE RESTRICT,
        PRIMARY KEY (batch_id, alert_id)
    )""",
}

BATCH_TRIGGER_DEFINITIONS = {
    "detection_batches_no_update_finalized": """CREATE TRIGGER detection_batches_no_update_finalized
        BEFORE UPDATE ON detection_batches
        WHEN OLD.state = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized detection batches are immutable'); END""",
    "detection_batches_no_delete_finalized": """CREATE TRIGGER detection_batches_no_delete_finalized
        BEFORE DELETE ON detection_batches
        WHEN OLD.state = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized detection batches are immutable'); END""",
    "batch_events_insert_only_while_writing": """CREATE TRIGGER batch_events_insert_only_while_writing
        BEFORE INSERT ON detection_batch_events
        WHEN (SELECT state FROM detection_batches WHERE batch_id = NEW.batch_id) != 'writing'
        BEGIN SELECT RAISE(ABORT, 'batch membership is closed'); END""",
    "batch_events_no_update_finalized": """CREATE TRIGGER batch_events_no_update_finalized
        BEFORE UPDATE ON detection_batch_events
        WHEN (SELECT state FROM detection_batches WHERE batch_id = OLD.batch_id) = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized batch membership is immutable'); END""",
    "batch_events_no_delete_finalized": """CREATE TRIGGER batch_events_no_delete_finalized
        BEFORE DELETE ON detection_batch_events
        WHEN (SELECT state FROM detection_batches WHERE batch_id = OLD.batch_id) = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized batch membership is immutable'); END""",
    "batch_alerts_insert_only_while_writing": """CREATE TRIGGER batch_alerts_insert_only_while_writing
        BEFORE INSERT ON detection_batch_alerts
        WHEN (SELECT state FROM detection_batches WHERE batch_id = NEW.batch_id) != 'writing'
        BEGIN SELECT RAISE(ABORT, 'batch alert membership is closed'); END""",
    "batch_alerts_no_update_finalized": """CREATE TRIGGER batch_alerts_no_update_finalized
        BEFORE UPDATE ON detection_batch_alerts
        WHEN (SELECT state FROM detection_batches WHERE batch_id = OLD.batch_id) = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized batch alert membership is immutable'); END""",
    "batch_alerts_no_delete_finalized": """CREATE TRIGGER batch_alerts_no_delete_finalized
        BEFORE DELETE ON detection_batch_alerts
        WHEN (SELECT state FROM detection_batches WHERE batch_id = OLD.batch_id) = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized batch alert membership is immutable'); END""",
    "batch_finalize_counts_match": """CREATE TRIGGER batch_finalize_counts_match
        BEFORE UPDATE OF state ON detection_batches
        WHEN NEW.state = 'finalized' AND OLD.state = 'writing'
        BEGIN
            SELECT CASE WHEN NEW.event_count !=
                (SELECT count(*) FROM detection_batch_events WHERE batch_id = OLD.batch_id)
                THEN RAISE(ABORT, 'batch event count mismatch') END;
            SELECT CASE WHEN NEW.alert_count !=
                (SELECT count(*) FROM detection_batch_alerts WHERE batch_id = OLD.batch_id)
                THEN RAISE(ABORT, 'batch alert count mismatch') END;
        END""",
    "batch_events_protect_finalized_source_update": """CREATE TRIGGER batch_events_protect_finalized_source_update
        BEFORE UPDATE ON security_events
        WHEN EXISTS (SELECT 1 FROM detection_batch_events AS dbe
            JOIN detection_batches AS db ON db.batch_id = dbe.batch_id
            WHERE dbe.event_id = OLD.event_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch source events are immutable'); END""",
    "batch_events_protect_finalized_source_delete": """CREATE TRIGGER batch_events_protect_finalized_source_delete
        BEFORE DELETE ON security_events
        WHEN EXISTS (SELECT 1 FROM detection_batch_events AS dbe
            JOIN detection_batches AS db ON db.batch_id = dbe.batch_id
            WHERE dbe.event_id = OLD.event_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch source events are immutable'); END""",
    "batch_alerts_protect_finalized_source_update": """CREATE TRIGGER batch_alerts_protect_finalized_source_update
        BEFORE UPDATE ON alerts
        WHEN EXISTS (SELECT 1 FROM detection_batch_alerts AS dba
            JOIN detection_batches AS db ON db.batch_id = dba.batch_id
            WHERE dba.alert_id = OLD.alert_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch source alerts are immutable'); END""",
    "batch_alerts_protect_finalized_source_delete": """CREATE TRIGGER batch_alerts_protect_finalized_source_delete
        BEFORE DELETE ON alerts
        WHEN EXISTS (SELECT 1 FROM detection_batch_alerts AS dba
            JOIN detection_batches AS db ON db.batch_id = dba.batch_id
            WHERE dba.alert_id = OLD.alert_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch source alerts are immutable'); END""",
    "batch_alerts_protect_finalized_link_insert": """CREATE TRIGGER batch_alerts_protect_finalized_link_insert
        BEFORE INSERT ON alert_events
        WHEN EXISTS (SELECT 1 FROM detection_batch_alerts AS dba
            JOIN detection_batches AS db ON db.batch_id = dba.batch_id
            WHERE dba.alert_id = NEW.alert_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch alert links are immutable'); END""",
    "batch_alerts_protect_finalized_link_delete": """CREATE TRIGGER batch_alerts_protect_finalized_link_delete
        BEFORE DELETE ON alert_events
        WHEN EXISTS (SELECT 1 FROM detection_batch_alerts AS dba
            JOIN detection_batches AS db ON db.batch_id = dba.batch_id
            WHERE dba.alert_id = OLD.alert_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch alert links are immutable'); END""",
    "batch_alerts_protect_finalized_link_update": """CREATE TRIGGER batch_alerts_protect_finalized_link_update
        BEFORE UPDATE ON alert_events
        WHEN EXISTS (SELECT 1 FROM detection_batch_alerts AS dba
            JOIN detection_batches AS db ON db.batch_id = dba.batch_id
            WHERE dba.alert_id = OLD.alert_id AND db.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'finalized batch alert links are immutable'); END""",
}


def _canonical_batch_id(batch_id: Any) -> str:
    if not isinstance(batch_id, str):
        raise ValueError("Batch ID must be a canonical UUID")
    try:
        parsed = uuid.UUID(batch_id)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Batch ID must be a canonical UUID") from None
    if str(parsed) != batch_id:
        raise ValueError("Batch ID must be a canonical UUID")
    return batch_id


def canonical_batch_bytes(batch_id: str, events: Any) -> bytes:
    """Return versioned canonical UTF-8 bytes for a complete simulated batch.

    Events are normalized by the existing strict six-field contract, sorted by
    (timestamp, event_id), then serialized as compact, sorted-key JSON. The
    batch UUID and event count are included so the digest binds exact membership
    to one batch identity. Empty batches are valid and have a stable digest.
    """
    canonical_id = _canonical_batch_id(batch_id)
    normalized = normalize_events(events)
    ordered = sorted(normalized, key=lambda item: (item["timestamp"], item["event_id"]))
    records = [{field: item[field] for field in EVENT_FIELDS} for item in ordered]
    envelope = {
        "canonicalization_version": CANONICALIZATION_VERSION,
        "domain": DIGEST_DOMAIN,
        "batch_id": canonical_id,
        "event_count": len(records),
        "events": records,
    }
    try:
        serialized = json.dumps(
            envelope,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        raise ValueError("Batch content cannot be canonically serialized") from None
    return serialized.encode("utf-8")


def calculate_batch_digest(batch_id: str, events: Any) -> str:
    """Return the lowercase SHA-256 digest of canonical batch bytes."""
    return hashlib.sha256(canonical_batch_bytes(batch_id, events)).hexdigest()


def batch_marker_path(database_path: str | Path) -> Path:
    path = Path(database_path)
    return path.with_name(f".{path.name}.batch-store-created")


def _existing(candidate: Path) -> bool:
    return candidate.exists() or candidate.is_symlink()


def _expected_table_definitions() -> dict[str, str]:
    definitions = dict(EXPECTED_TABLE_DEFINITIONS)
    definitions.update(BATCH_TABLE_DEFINITIONS)
    return definitions


def _expected_triggers() -> dict[str, str]:
    return BATCH_TRIGGER_DEFINITIONS


def create_fresh_batch_database(database_path: str | Path) -> Path:
    """Exclusively create a separate schema-v3 database; never open an existing path.

    The marker is reserved first to prevent concurrent setup races. If database
    creation fails after the database file is exclusively created, the partial
    database is deliberately left for inspection and is never auto-deleted.
    """
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise BatchStoreError("An explicit local batch database path is required")
    path = Path(database_path).expanduser()
    marker = batch_marker_path(path)
    sidecars = [Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
    if any(_existing(item) for item in (path, marker, *sidecars)):
        raise BatchDatabasePathOccupied("The requested batch database path is already occupied")

    database_id = str(uuid.uuid4())
    marker_fd = None
    marker_identity = None
    connection = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        marker_fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        marker_identity = os.fstat(marker_fd)
        if any(_existing(item) for item in (path, *sidecars)):
            raise BatchDatabasePathOccupied("A database or SQLite sidecar appeared during setup")
        db_fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(db_fd)
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise sqlite3.DatabaseError("Foreign key enforcement is unavailable")
        definitions = _expected_table_definitions()
        with connection:
            for definition in definitions.values():
                connection.execute(definition)
            for definition in _expected_triggers().values():
                connection.execute(definition)
            connection.execute(
                "INSERT INTO dashboard_metadata (singleton, database_id, schema_version) VALUES (1, ?, ?)",
                (database_id, BATCH_SCHEMA_VERSION),
            )
        connection.execute(f"PRAGMA user_version = {BATCH_SCHEMA_VERSION}")
        marker_payload = {
            "database_id": database_id,
            "schema_version": BATCH_SCHEMA_VERSION,
            "store": "persistent-detection-batches",
        }
        with os.fdopen(marker_fd, "w", encoding="utf-8", newline="\n") as handle:
            marker_fd = None
            json.dump(marker_payload, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        verify_batch_database(path)
        return path
    except BatchDatabasePathOccupied:
        raise
    except (OSError, sqlite3.Error, TypeError, ValueError):
        raise BatchStoreError("Could not create the fresh batch database") from None
    finally:
        if connection is not None:
            connection.close()
        if marker_fd is not None:
            try:
                os.close(marker_fd)
            except OSError:
                pass
            if marker_identity is not None:
                try:
                    current = marker.lstat()
                    if (current.st_dev, current.st_ino) == (marker_identity.st_dev, marker_identity.st_ino):
                        marker.unlink()
                except OSError:
                    pass


def verify_batch_database(database_path: str | Path) -> None:
    """Read-only verify schema-v3 identity, tables, triggers and SQLite integrity."""
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise BatchStoreError("An explicit batch database path is required")
    path = Path(database_path).expanduser()
    marker = batch_marker_path(path)
    connection = None
    try:
        if not path.is_file() or path.is_symlink() or not marker.is_file() or marker.is_symlink():
            raise ValueError("Batch database or identity marker is missing")
        if marker.stat().st_size > 4096:
            raise ValueError("Batch marker is oversized")
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        if not isinstance(marker_data, dict):
            raise ValueError("Batch marker is malformed")
        database_id = marker_data.get("database_id")
        parsed = uuid.UUID(database_id) if isinstance(database_id, str) else None
        if (
            parsed is None or str(parsed) != database_id
            or type(marker_data.get("schema_version")) is not int
            or marker_data.get("schema_version") != BATCH_SCHEMA_VERSION
            or marker_data.get("store") != "persistent-detection-batches"
        ):
            raise ValueError("Batch marker identity is malformed")

        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        connection.execute("PRAGMA query_only = ON")
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("SQLite integrity check failed")
        definitions = _expected_table_definitions()
        actual_tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        if actual_tables != set(definitions):
            raise ValueError("Batch database table set does not match schema v3")
        for table, expected_sql in definitions.items():
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            ).fetchone()
            if row is None or _canonical_sql(row[0]) != _canonical_sql(expected_sql):
                raise ValueError("Batch database table definition does not match schema v3")
        expected_triggers = _expected_triggers()
        actual_triggers = {
            row[0]: row[1] for row in connection.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
            )
        }
        if set(actual_triggers) != set(expected_triggers):
            raise ValueError("Batch database trigger set does not match schema v3")
        for name, expected_sql in expected_triggers.items():
            if _canonical_sql(actual_triggers[name]) != _canonical_sql(expected_sql):
                raise ValueError("Batch database trigger definition does not match schema v3")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("Batch database foreign-key check failed")
        metadata = connection.execute(
            "SELECT database_id, schema_version FROM dashboard_metadata WHERE singleton = 1"
        ).fetchone()
        if (
            metadata is None or metadata[1] != BATCH_SCHEMA_VERSION
            or not isinstance(metadata[0], str)
            or not secrets.compare_digest(metadata[0], database_id)
        ):
            raise ValueError("Batch database identity does not match its marker")
        if connection.execute("PRAGMA user_version").fetchone()[0] != BATCH_SCHEMA_VERSION:
            raise ValueError("Batch database user_version does not match schema v3")
    except (OSError, sqlite3.Error, TypeError, ValueError, json.JSONDecodeError):
        raise BatchStoreError("The batch database identity or schema could not be verified") from None
    finally:
        if connection is not None:
            connection.close()


class BatchConflict(BatchStoreError):
    """A batch ID or globally unique event/alert ID is already recorded."""


class BatchNotFound(BatchStoreError):
    """The requested batch ID is not present in the verified batch store."""


class BatchIntegrityError(BatchStoreError):
    """Persisted batch content does not match its recorded membership or digest."""


def _batch_connection(database_path: str | Path, *, read_only: bool = False) -> sqlite3.Connection:
    verify_batch_database(database_path)
    path = Path(database_path).expanduser()
    target = path.resolve().as_uri() + ("?mode=ro" if read_only else "")
    connection = sqlite3.connect(target, uri=read_only, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        connection.close()
        raise BatchStoreError("Batch database foreign-key enforcement is unavailable")
    if read_only:
        connection.execute("PRAGMA query_only = ON")
    return connection


def persist_detection_batch(
    database_path: str | Path,
    batch_id: str,
    events: Any,
    alerts: Any,
    *,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Atomically persist exact event and alert membership for one detection run."""
    from app.log_parser import normalize_events

    canonical_id = _canonical_batch_id(batch_id)
    normalized = normalize_events(events)
    if not isinstance(alerts, (list, tuple)):
        raise ValueError("Alerts must be a list or tuple")
    event_by_id = {event["event_id"]: event for event in normalized}
    if created_at is None:
        created_at = format_utc_timestamp(datetime.now(timezone.utc))
    if not isinstance(created_at, str) or len(created_at) != 20 or not created_at.endswith("Z"):
        raise ValueError("Batch creation timestamp must use canonical UTC format")
    try:
        parsed_created_at = datetime.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if format_utc_timestamp(parsed_created_at) != created_at:
            raise ValueError("Batch creation timestamp is not canonical")
    except ValueError:
        raise ValueError("Batch creation timestamp is invalid") from None

    prepared = []
    for alert in alerts:
        record = _prepare_alert(alert, default_window_seconds=300)
        if any(event_id not in event_by_id for event_id in record["related_event_ids"]):
            raise ValueError("Alert references an event outside this detection batch")
        prepared.append(record)
    if len({record["alert_id"] for record in prepared}) != len(prepared):
        raise ValueError("Duplicate alert IDs are not accepted")

    digest = calculate_batch_digest(canonical_id, normalized)
    connection = _batch_connection(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """INSERT INTO detection_batches
            (batch_id, batch_contract_version, canonicalization_version, created_at,
             event_count, alert_count, event_digest_algorithm, event_digest, simulated_only, state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'writing')""",
            (canonical_id, BATCH_CONTRACT_VERSION, CANONICALIZATION_VERSION,
             created_at, len(normalized), len(prepared), DIGEST_ALGORITHM, digest),
        )
        connection.executemany(
            """INSERT INTO security_events
            (event_id, username, event_type, simulated_source_id, timestamp, simulated)
            VALUES (?, ?, ?, ?, ?, 1)""",
            [(item["event_id"], item["username"], item["event_type"],
              item["simulated_source_id"], item["timestamp"]) for item in normalized],
        )
        ordered = sorted(normalized, key=lambda item: (item["timestamp"], item["event_id"]))
        connection.executemany(
            "INSERT INTO detection_batch_events(batch_id, event_id, ordinal) VALUES (?, ?, ?)",
            [(canonical_id, item["event_id"], ordinal) for ordinal, item in enumerate(ordered)],
        )
        _insert_alert_records(connection, prepared)
        connection.executemany(
            "INSERT INTO detection_batch_alerts(batch_id, alert_id) VALUES (?, ?)",
            [(canonical_id, item["alert_id"]) for item in prepared],
        )
        connection.execute(
            "UPDATE detection_batches SET state = 'finalized' WHERE batch_id = ?",
            (canonical_id,),
        )
        connection.commit()
        return {
            "batch_id": canonical_id,
            "created_at": created_at,
            "event_count": len(normalized),
            "alert_count": len(prepared),
            "event_digest_algorithm": DIGEST_ALGORITHM,
            "event_digest": digest,
            "state": "finalized",
        }
    except ValueError:
        connection.rollback()
        raise
    except sqlite3.IntegrityError:
        connection.rollback()
        raise BatchConflict("Batch ID, event ID, alert ID, or relationship conflicts with stored data") from None
    except sqlite3.Error:
        connection.rollback()
        raise BatchStoreError("Could not atomically persist the detection batch") from None
    finally:
        connection.close()


def get_detection_batch(database_path: str | Path, batch_id: str) -> dict[str, Any]:
    """Reload and verify a complete finalized batch from persistent membership."""
    canonical_id = _canonical_batch_id(batch_id)
    connection = _batch_connection(database_path, read_only=True)
    try:
        batch = connection.execute(
            "SELECT * FROM detection_batches WHERE batch_id = ?", (canonical_id,)
        ).fetchone()
        if batch is None:
            raise BatchNotFound("The requested detection batch was not found")
        if (
            batch["state"] != "finalized"
            or batch["simulated_only"] != 1
            or batch["batch_contract_version"] != BATCH_CONTRACT_VERSION
            or batch["canonicalization_version"] != CANONICALIZATION_VERSION
            or batch["event_digest_algorithm"] != DIGEST_ALGORITHM
        ):
            raise BatchIntegrityError("The requested detection batch is unsupported or not finalized simulated data")
        event_rows = connection.execute(
            """SELECT se.event_id, se.username, se.event_type, se.simulated_source_id,
                      se.timestamp, se.simulated, dbe.ordinal
               FROM detection_batch_events AS dbe
               LEFT JOIN security_events AS se ON se.event_id = dbe.event_id
               WHERE dbe.batch_id = ? ORDER BY dbe.ordinal""",
            (canonical_id,),
        ).fetchall()
        if any(row["event_id"] is None for row in event_rows):
            raise BatchIntegrityError("A persisted batch event is missing")
        if [row["ordinal"] for row in event_rows] != list(range(len(event_rows))):
            raise BatchIntegrityError("Persisted event membership ordering is incomplete")
        if any(row["simulated"] != 1 for row in event_rows):
            raise BatchIntegrityError("A batch contains a non-simulated event")
        events = [{field: (row[field] == 1 if field == "simulated" else row[field]) for field in EVENT_FIELDS} for row in event_rows]
        alert_rows = connection.execute(
            """SELECT a.alert_id, a.username, a.rule_id, a.severity, a.description,
                      a.detection_timestamp
               FROM detection_batch_alerts AS dba
               LEFT JOIN alerts AS a ON a.alert_id = dba.alert_id
               WHERE dba.batch_id = ? ORDER BY a.alert_id""",
            (canonical_id,),
        ).fetchall()
        if any(row["alert_id"] is None for row in alert_rows):
            raise BatchIntegrityError("A persisted batch alert is missing")
        event_ids = {event["event_id"] for event in events}
        alerts = []
        for row in alert_rows:
            links = connection.execute(
                "SELECT event_id FROM alert_events WHERE alert_id = ? ORDER BY rowid",
                (row["alert_id"],),
            ).fetchall()
            linked_ids = [item["event_id"] for item in links]
            if not linked_ids or len(linked_ids) != len(set(linked_ids)) or not set(linked_ids).issubset(event_ids):
                raise BatchIntegrityError("An alert references missing or out-of-batch events")
            alerts.append({
                "alert_id": row["alert_id"],
                "username": row["username"],
                "rule_id": row["rule_id"],
                "severity": row["severity"],
                "description": row["description"],
                "detection_timestamp": row["detection_timestamp"],
                "related_event_ids": linked_ids,
            })
        if len(events) != batch["event_count"] or len(alerts) != batch["alert_count"]:
            raise BatchIntegrityError("Persisted batch counts do not match membership")
        if calculate_batch_digest(canonical_id, events) != batch["event_digest"]:
            raise BatchIntegrityError("Persisted batch content does not match its digest")
        return {
            "batch_id": batch["batch_id"],
            "batch_contract_version": batch["batch_contract_version"],
            "canonicalization_version": batch["canonicalization_version"],
            "created_at": batch["created_at"],
            "event_count": batch["event_count"],
            "alert_count": batch["alert_count"],
            "event_digest_algorithm": batch["event_digest_algorithm"],
            "event_digest": batch["event_digest"],
            "simulated_only": bool(batch["simulated_only"]),
            "state": batch["state"],
            "events": events,
            "alerts": alerts,
            "provenance_status": "locally_recorded_integrity_checked_not_authenticated",
        }
    except BatchStoreError:
        raise
    except (sqlite3.Error, TypeError, ValueError, KeyError):
        raise BatchIntegrityError("The persisted detection batch could not be verified") from None
    finally:
        connection.close()


def inspect_legacy_batch_history(database_path: str | Path) -> dict[str, Any]:
    """Read-only classify schema-v2 records without inventing batch membership."""
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise BatchStoreError("An explicit legacy database path is required")
    path = Path(database_path).expanduser()
    connection = None
    try:
        if not path.is_file() or path.is_symlink():
            raise ValueError("Legacy database is unavailable")
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        connection.execute("PRAGMA query_only = ON")
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        if tables != set(EXPECTED_TABLE_DEFINITIONS):
            raise ValueError("Database is not the expected schema-v2 store")
        for table, expected_sql in EXPECTED_TABLE_DEFINITIONS.items():
            row = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            if row is None or _canonical_sql(row[0]) != _canonical_sql(expected_sql):
                raise ValueError("Legacy schema definition is not recognized")
        event_count = connection.execute("SELECT count(*) FROM security_events").fetchone()[0]
        alert_count = connection.execute("SELECT count(*) FROM alerts").fetchone()[0]
        return {
            "schema_version": 2,
            "event_count": event_count,
            "alert_count": alert_count,
            "batch_membership": "unknown_unverifiable",
            "migration_performed": False,
            "retrospective_batch_ids_assigned": False,
            "historical_records_modified": False,
        }
    except (OSError, sqlite3.Error, TypeError, ValueError):
        raise BatchStoreError("Legacy batch history could not be safely classified") from None
    finally:
        if connection is not None:
            connection.close()
