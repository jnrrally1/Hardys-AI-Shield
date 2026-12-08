"""Explicit-path, additive SQLite store for independently verified new-rule evidence.

This module never opens the legacy database and refuses to create or overwrite any
existing file. All writes require successful replay verification first.
"""

import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.storage import DEFAULT_DATABASE_PATH
from app.additional_evidence_verifier import verify_additional_alerts
from app.additional_v2_evidence_verifier import verify_additional_v2_alerts

STORE_SCHEMA_VERSION = "additional-evidence-store-v1"
_METADATA_SQL = """CREATE TABLE store_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version TEXT NOT NULL CHECK (schema_version = 'additional-evidence-store-v1')
)"""
_BATCH_SQL = """CREATE TABLE evidence_batches (
    batch_id TEXT PRIMARY KEY CHECK (length(batch_id) = 32),
    contract_version TEXT NOT NULL CHECK (contract_version IN ('additional-evidence-v1', 'additional-evidence-v2')),
    events_json TEXT NOT NULL,
    configuration_json TEXT NOT NULL,
    baseline_json TEXT,
    alerts_json TEXT NOT NULL,
    verified_alert_count INTEGER NOT NULL CHECK (verified_alert_count >= 0),
    created_at TEXT NOT NULL
)"""


class AdditionalEvidenceStoreError(ValueError):
    """The additional evidence store path or persisted record is invalid."""


def _database_path(value: Any) -> Path:
    if value is None or not str(value).strip():
        raise AdditionalEvidenceStoreError("An explicit additional-evidence database path is required")
    requested = Path(value).expanduser()
    if requested.is_symlink():
        raise AdditionalEvidenceStoreError("Symbolic-link database paths are not permitted")
    target = requested.resolve(strict=False)
    if target == DEFAULT_DATABASE_PATH.resolve(strict=False):
        raise AdditionalEvidenceStoreError("The legacy default database path is not permitted")
    if not target.parent.is_dir():
        raise AdditionalEvidenceStoreError("The database parent directory must already exist")
    return target


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _verify(contract_version: str, events: Any, configuration: Any,
            baseline: Any, alerts: Any) -> dict[str, Any]:
    if contract_version == "additional-evidence-v1":
        if baseline is not None:
            raise AdditionalEvidenceStoreError("A v1 evidence batch cannot include a v2 baseline")
        return verify_additional_alerts(events, configuration, alerts)
    if contract_version == "additional-evidence-v2":
        return verify_additional_v2_alerts(events, configuration, baseline, alerts)
    raise AdditionalEvidenceStoreError("Unsupported additional evidence contract version")


def persist_verified_additional_batch(
    database_path: Any, contract_version: str, events: Any,
    configuration: Any, alerts: Any, baseline: Any = None,
) -> dict[str, Any]:
    """Verify then persist a batch to a brand-new, caller-selected database file."""
    target = _database_path(database_path)
    verification = _verify(contract_version, events, configuration, baseline, alerts)
    batch_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    payloads = (
        _json(events), _json(configuration),
        None if baseline is None else _json(baseline), _json(alerts),
    )
    descriptor = None
    try:
        descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        descriptor = None
        with closing(sqlite3.connect(str(target))) as connection:
            with connection:
                connection.execute("PRAGMA foreign_keys = ON")
                connection.execute(_METADATA_SQL)
                connection.execute(_BATCH_SQL)
                connection.execute(
                    "INSERT INTO store_metadata (singleton, schema_version) VALUES (1, ?)",
                    (STORE_SCHEMA_VERSION,),
                )
                connection.execute(
                    """INSERT INTO evidence_batches
                    (batch_id, contract_version, events_json, configuration_json,
                     baseline_json, alerts_json, verified_alert_count, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (batch_id, contract_version, *payloads,
                     verification["verified_alert_count"], created_at),
                )
        return {
            "batch_id": batch_id,
            "contract_version": contract_version,
            "verified": True,
            "verified_alert_count": verification["verified_alert_count"],
            "created_at": created_at,
            "database_path": str(target),
        }
    except FileExistsError:
        raise AdditionalEvidenceStoreError("The selected database file already exists; refusing to overwrite it") from None
    except Exception:
        if target.exists():
            target.unlink()
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)


def load_verified_additional_batch(database_path: Any, batch_id: str) -> dict[str, Any]:
    """Read a stored batch in SQLite read-only mode and independently replay it again."""
    target = _database_path(database_path)
    if not target.is_file():
        raise AdditionalEvidenceStoreError("Additional evidence database does not exist")
    if not isinstance(batch_id, str) or len(batch_id) != 32 or any(c not in "0123456789abcdef" for c in batch_id):
        raise AdditionalEvidenceStoreError("Batch identifier is invalid")

    uri = "file:" + quote(str(target), safe="/") + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            connection.execute("PRAGMA query_only = ON")
            integrity = connection.execute("PRAGMA integrity_check").fetchone()
            if integrity != ("ok",):
                raise AdditionalEvidenceStoreError("Additional evidence database integrity check failed")
            objects = connection.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE type IN ('table', 'view', 'trigger') AND name NOT LIKE 'sqlite_%' "
                "ORDER BY type, name"
            ).fetchall()
            expected = {
                ("table", "store_metadata", " ".join(_METADATA_SQL.split())),
                ("table", "evidence_batches", " ".join(_BATCH_SQL.split())),
            }
            actual = {(kind, name, " ".join(sql.split())) for kind, name, sql in objects}
            if actual != expected:
                raise AdditionalEvidenceStoreError("Additional evidence store schema is invalid")
            metadata = connection.execute(
                "SELECT schema_version FROM store_metadata WHERE singleton = 1"
            ).fetchone()
            if metadata != (STORE_SCHEMA_VERSION,):
                raise AdditionalEvidenceStoreError("Additional evidence store schema version is invalid")
            row = connection.execute(
                """SELECT contract_version, events_json, configuration_json,
                          baseline_json, alerts_json, verified_alert_count, created_at
                   FROM evidence_batches WHERE batch_id = ?""",
                (batch_id,),
            ).fetchone()
    except sqlite3.Error:
        raise AdditionalEvidenceStoreError("Additional evidence database is invalid or unreadable") from None
    if row is None:
        raise AdditionalEvidenceStoreError("Additional evidence batch was not found")

    contract_version, events_json, config_json, baseline_json, alerts_json, count, created_at = row
    try:
        events = json.loads(events_json)
        configuration = json.loads(config_json)
        baseline = None if baseline_json is None else json.loads(baseline_json)
        alerts = json.loads(alerts_json)
        verification = _verify(contract_version, events, configuration, baseline, alerts)
        if verification["verified_alert_count"] != count:
            raise AdditionalEvidenceStoreError("Stored verified alert count does not match replay")
    except AdditionalEvidenceStoreError:
        raise
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        raise AdditionalEvidenceStoreError("Stored additional evidence failed independent replay") from None

    return {
        "batch_id": batch_id,
        "contract_version": contract_version,
        "created_at": created_at,
        "verified": True,
        "verified_alert_count": count,
        "verified_alerts": verification["verified_alerts"],
        "limitations": verification["limitations"],
    }
