"""Standalone, additive SQLite evidence store for Priority 2 contract v3.

This store is deliberately separate from the existing schema-v2 database and
the existing v1/v2 evidence stores. Callers must provide an explicit path.
"""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from app.event_contract_v3 import normalize_v3_events
from app.storage import DEFAULT_DATABASE_PATH
from app.evidence_store_common import canonical_evidence_json, domain_separated_sha256
from app.priority2_evidence_verifier import (
    EVIDENCE_CONTRACT_VERSION, Priority2EvidenceError,
    verify_priority2_batch1_alerts,
)

STORE_SCHEMA_VERSION = 1
MAX_EVENTS = 10_000
MAX_ALERTS = 10_000
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024


class Priority2StoreError(ValueError):
    """Priority 2 evidence-store operation failed."""


class Priority2StoreNotFound(Priority2StoreError):
    """Requested Priority 2 evidence set does not exist."""


def _canonical(value: Any) -> str:
    return canonical_evidence_json(value, ensure_ascii=True)


def _digest(domain: str, value: Any) -> str:
    return domain_separated_sha256(domain, value, ensure_ascii=True)

def _path(value: str | Path) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise Priority2StoreError("An explicit database path is required")
    path = Path(value).expanduser()
    if path.resolve(strict=False) == DEFAULT_DATABASE_PATH.resolve(strict=False):
        raise Priority2StoreError("The legacy default database path is not permitted")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise Priority2StoreError("Database path must be a regular non-symlink file")
    return path


def _reject_existing_sqlite_sidecars(path: Path) -> None:
    """Refuse initialization when any related SQLite sidecar already exists."""
    sidecars = [Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
    if any(item.exists() or item.is_symlink() for item in sidecars):
        raise Priority2StoreError(
            "A SQLite sidecar already exists; refusing to initialize this database path"
        )


def initialize_priority2_evidence_store(database_path: str | Path) -> dict[str, Any]:
    """Create a new, independent store; never opens or migrates an existing file."""
    path = _path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_existing_sqlite_sidecars(path)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    except FileExistsError:
        raise Priority2StoreError("Database path already exists; refusing to overwrite or migrate it") from None
    except OSError:
        raise Priority2StoreError("Could not exclusively create the requested database") from None
    os.close(fd)
    connection = None
    store_id = str(uuid.uuid4())
    try:
        _reject_existing_sqlite_sidecars(path)
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.executescript("""
            CREATE TABLE store_metadata (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                store_id TEXT NOT NULL UNIQUE,
                schema_version INTEGER NOT NULL CHECK(schema_version=1)
            );
            CREATE TABLE priority2_evidence_sets (
                evidence_set_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                event_count INTEGER NOT NULL CHECK(event_count BETWEEN 1 AND 10000),
                alert_count INTEGER NOT NULL CHECK(alert_count BETWEEN 0 AND 10000),
                event_digest TEXT NOT NULL CHECK(length(event_digest)=64),
                evidence_digest TEXT NOT NULL CHECK(length(evidence_digest)=64),
                events_json TEXT NOT NULL,
                alerts_json TEXT NOT NULL
            );
        """)
        connection.execute(
            "INSERT INTO store_metadata(singleton,store_id,schema_version) VALUES(1,?,?)",
            (store_id, STORE_SCHEMA_VERSION),
        )
        connection.commit()
    except (OSError, sqlite3.Error):
        if connection is not None:
            connection.close()
        raise Priority2StoreError("Could not initialize the new Priority 2 evidence store") from None
    finally:
        if connection is not None:
            connection.close()
    return {"store_id": store_id, "schema_version": STORE_SCHEMA_VERSION, "state": "created"}


def _connect_readonly(path: Path) -> sqlite3.Connection:
    if not path.is_file() or path.is_symlink():
        raise Priority2StoreError("Priority 2 evidence database is missing or invalid")
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def _validate_store(connection: sqlite3.Connection) -> None:
    check = connection.execute("PRAGMA quick_check").fetchone()
    if check is None or check[0] != "ok":
        raise Priority2StoreError("Priority 2 evidence database integrity check failed")
    meta = connection.execute(
        "SELECT store_id,schema_version FROM store_metadata WHERE singleton=1"
    ).fetchone()
    if (meta is None or type(meta["schema_version"]) is not int
            or meta["schema_version"] != STORE_SCHEMA_VERSION):
        raise Priority2StoreError("Priority 2 evidence store schema is unsupported")
    tables = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}
    if tables != {"store_metadata", "priority2_evidence_sets"}:
        raise Priority2StoreError("Priority 2 evidence store schema is unexpected")


def persist_priority2_evidence_set(
    database_path: str | Path, events: Any, alerts: Any,
) -> dict[str, Any]:
    """Replay-check and atomically persist one complete synthetic v3 batch."""
    try:
        normalized = normalize_v3_events(events)
        if not isinstance(alerts, list) or len(alerts) > MAX_ALERTS or len(normalized) > MAX_EVENTS:
            raise Priority2StoreError("Evidence batch exceeds supported bounds")
        replay = verify_priority2_batch1_alerts(normalized, alerts)
        if replay.get("verified") is not True:
            raise Priority2StoreError("Evidence did not pass independent replay")
        ordered_events = sorted(normalized, key=lambda item: (item["timestamp"], item["event_id"]))
        ordered_alerts = sorted(replay["verified_alerts"], key=lambda item: (
            item["rule_id"], item["detection_timestamp"], tuple(item["related_event_ids"])
        ))
        events_json, alerts_json = _canonical(ordered_events), _canonical(ordered_alerts)
        if len(events_json.encode()) + len(alerts_json.encode()) > MAX_DOCUMENT_BYTES:
            raise Priority2StoreError("Evidence document exceeds the supported size limit")
        event_digest = _digest("ug-ienabler-ai-shield/priority2-events-v3", ordered_events)
        evidence_material = {
            "event_digest": event_digest,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "events": ordered_events,
            "alerts": ordered_alerts,
        }
        evidence_digest = _digest("ug-ienabler-ai-shield/priority2-evidence-v1", evidence_material)
        evidence_set_id = "priority2-v1:" + evidence_digest
        from datetime import datetime, timezone
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        path = _path(database_path)
        connection = _connect_readonly(path)
        connection.close()
        writer = sqlite3.connect(path)
        writer.row_factory = sqlite3.Row
        try:
            writer.execute("BEGIN IMMEDIATE")
            _validate_store(writer)
            existing = writer.execute(
                "SELECT evidence_digest FROM priority2_evidence_sets WHERE evidence_set_id=?",
                (evidence_set_id,),
            ).fetchone()
            if existing:
                if existing[0] != evidence_digest:
                    raise Priority2StoreError("Evidence-set identifier collision")
                writer.rollback()
                return {"evidence_set_id": evidence_set_id, "state": "already_present",
                        "event_digest": event_digest, "evidence_digest": evidence_digest}
            writer.execute("""
                INSERT INTO priority2_evidence_sets
                (evidence_set_id,created_at,event_count,alert_count,event_digest,evidence_digest,events_json,alerts_json)
                VALUES(?,?,?,?,?,?,?,?)
            """, (evidence_set_id, created_at, len(ordered_events), len(ordered_alerts),
                  event_digest, evidence_digest, events_json, alerts_json))
            writer.commit()
        except Exception:
            writer.rollback()
            raise
        finally:
            writer.close()
        return {"evidence_set_id": evidence_set_id, "state": "finalized",
                "event_digest": event_digest, "evidence_digest": evidence_digest}
    except Priority2EvidenceError:
        raise Priority2StoreError("Priority 2 evidence failed independent replay") from None
    except (TypeError, ValueError, KeyError, sqlite3.Error):
        raise Priority2StoreError("Priority 2 evidence could not be validated or persisted") from None


def get_priority2_evidence_set(database_path: str | Path, evidence_set_id: str) -> dict[str, Any]:
    """Read one set in read-only mode and validate canonical JSON and digests."""
    if not isinstance(evidence_set_id, str) or not evidence_set_id.startswith("priority2-v1:"):
        raise Priority2StoreError("Evidence-set identifier is invalid")
    connection = _connect_readonly(_path(database_path))
    try:
        _validate_store(connection)
        row = connection.execute(
            "SELECT * FROM priority2_evidence_sets WHERE evidence_set_id=?", (evidence_set_id,)
        ).fetchone()
        if row is None:
            raise Priority2StoreNotFound("Priority 2 evidence set was not found")
        if (row["event_count"] < 1 or row["event_count"] > MAX_EVENTS
                or row["alert_count"] < 0 or row["alert_count"] > MAX_ALERTS
                or len(row["events_json"].encode()) + len(row["alerts_json"].encode()) > MAX_DOCUMENT_BYTES):
            raise Priority2StoreError("Stored evidence bounds are invalid")
        events, alerts = json.loads(row["events_json"]), json.loads(row["alerts_json"])
        if _canonical(events) != row["events_json"] or _canonical(alerts) != row["alerts_json"]:
            raise Priority2StoreError("Stored evidence is not canonical")
        normalized = normalize_v3_events(events)
        if normalized != events or len(events) != row["event_count"] or len(alerts) != row["alert_count"]:
            raise Priority2StoreError("Stored evidence counts or event ordering are invalid")
        event_digest = _digest("ug-ienabler-ai-shield/priority2-events-v3", events)
        material = {"event_digest": event_digest, "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
                    "events": events, "alerts": alerts}
        evidence_digest = _digest("ug-ienabler-ai-shield/priority2-evidence-v1", material)
        if (event_digest != row["event_digest"] or evidence_digest != row["evidence_digest"]
                or evidence_set_id != "priority2-v1:" + evidence_digest):
            raise Priority2StoreError("Stored evidence digest or identity does not match")
        return {"evidence_set_id": evidence_set_id, "created_at": row["created_at"],
                "events": events, "alerts": alerts, "event_digest": event_digest,
                "evidence_digest": evidence_digest}
    except (json.JSONDecodeError, TypeError, ValueError, KeyError):
        raise Priority2StoreError("Stored Priority 2 evidence is invalid") from None
    finally:
        connection.close()


def verify_priority2_evidence_set(database_path: str | Path, evidence_set_id: str) -> dict[str, Any]:
    """Read-only integrity check plus independent replay; no authenticity is implied."""
    try:
        record = get_priority2_evidence_set(database_path, evidence_set_id)
        replay = verify_priority2_batch1_alerts(record["events"], record["alerts"])
        if replay.get("verified") is not True:
            return {"status": "invalid", "reason": "independent_replay_mismatch"}
        return {"status": "verified_internal_integrity_and_replay",
                "evidence_set_id": evidence_set_id, "event_count": len(record["events"]),
                "alert_count": len(record["alerts"]), "event_digest": record["event_digest"],
                "evidence_digest": record["evidence_digest"], "authenticity": "unavailable",
                "authorization": "unavailable", "provenance": "not_established"}
    except Priority2StoreNotFound:
        return {"status": "unverifiable", "reason": "evidence_set_not_found"}
    except Priority2StoreError:
        return {"status": "invalid", "reason": "store_or_evidence_invalid",
                "authenticity": "unavailable", "authorization": "unavailable",
                "provenance": "not_established"}


def list_priority2_evidence_sets(database_path: str | Path, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """Return bounded metadata only; listing does not verify evidence."""
    if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
        raise Priority2StoreError("Evidence listing bounds are invalid")
    connection = _connect_readonly(_path(database_path))
    try:
        _validate_store(connection)
        rows = connection.execute("""
            SELECT evidence_set_id,created_at,event_count,alert_count,event_digest,evidence_digest
            FROM priority2_evidence_sets ORDER BY created_at,evidence_set_id LIMIT ? OFFSET ?
        """, (limit, offset)).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()
