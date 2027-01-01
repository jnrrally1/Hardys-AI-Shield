"""Standalone additive SQLite evidence store for Priority 3 contract v4."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from app.event_contract_v4 import normalize_v4_events
from app.storage import DEFAULT_DATABASE_PATH
from app.evidence_store_common import canonical_evidence_json, domain_separated_sha256
from app.priority3_evidence_verifier import (
    EVIDENCE_CONTRACT_VERSION, Priority3EvidenceError, verify_priority3_batch,
)

STORE_SCHEMA_VERSION = 1
MAX_EVENTS = 10_000
MAX_ALERTS = 10_000
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024


class Priority3StoreError(ValueError):
    """Priority 3 evidence-store operation failed."""


class Priority3StoreNotFound(Priority3StoreError):
    """Requested Priority 3 evidence set does not exist."""


def _canonical(value: Any) -> str:
    return canonical_evidence_json(value, ensure_ascii=True)


def _digest(domain: str, value: Any) -> str:
    return domain_separated_sha256(domain, value, ensure_ascii=True)

def _path(value: str | Path) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise Priority3StoreError("An explicit Priority 3 database path is required")
    path = Path(value).expanduser()
    if path.resolve(strict=False) == DEFAULT_DATABASE_PATH.resolve(strict=False):
        raise Priority3StoreError("The legacy default database path is not permitted")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise Priority3StoreError("Database path must be a regular non-symlink file")
    return path


def _reject_existing_sqlite_sidecars(path: Path) -> None:
    """Refuse initialization when any related SQLite sidecar already exists."""
    sidecars = [Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
    if any(item.exists() or item.is_symlink() for item in sidecars):
        raise Priority3StoreError(
            "A SQLite sidecar already exists; refusing to initialize this database path"
        )


def initialize_priority3_evidence_store(database_path: str | Path) -> dict[str, Any]:
    """Exclusively create a new store; never overwrite or migrate an existing file."""
    path = _path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_existing_sqlite_sidecars(path)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    except FileExistsError:
        raise Priority3StoreError("Database path already exists; refusing to overwrite or migrate it") from None
    except OSError:
        raise Priority3StoreError("Could not exclusively create the requested Priority 3 database") from None
    os.close(descriptor)
    connection = None
    store_id = str(uuid.uuid4())
    try:
        _reject_existing_sqlite_sidecars(path)
        connection = sqlite3.connect(path)
        connection.executescript("""
            CREATE TABLE store_metadata (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                store_id TEXT NOT NULL UNIQUE,
                schema_version INTEGER NOT NULL CHECK(schema_version=1)
            );
            CREATE TABLE priority3_evidence_sets (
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
        raise Priority3StoreError("Could not initialize the new Priority 3 evidence store") from None
    finally:
        if connection is not None:
            connection.close()
    return {"store_id": store_id, "schema_version": STORE_SCHEMA_VERSION, "state": "created"}


def _connect_readonly(path: Path) -> sqlite3.Connection:
    if not path.is_file() or path.is_symlink():
        raise Priority3StoreError("Priority 3 evidence database is missing or invalid")
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def _validate_store(connection: sqlite3.Connection) -> None:
    check = connection.execute("PRAGMA quick_check").fetchone()
    if check is None or check[0] != "ok":
        raise Priority3StoreError("Priority 3 evidence database integrity check failed")
    metadata = connection.execute(
        "SELECT store_id,schema_version FROM store_metadata WHERE singleton=1"
    ).fetchone()
    if metadata is None or type(metadata["schema_version"]) is not int or metadata["schema_version"] != STORE_SCHEMA_VERSION:
        raise Priority3StoreError("Priority 3 evidence-store schema is unsupported")
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables != {"store_metadata", "priority3_evidence_sets"}:
        raise Priority3StoreError("Priority 3 evidence-store schema is unexpected")


def persist_priority3_evidence_set(database_path: str | Path, events: Any, alerts: Any) -> dict[str, Any]:
    """Replay-check and atomically persist one synthetic v4 evidence batch."""
    try:
        normalized = normalize_v4_events(events)
        if len(normalized) > MAX_EVENTS or not isinstance(alerts, list) or len(alerts) > MAX_ALERTS:
            raise Priority3StoreError("Evidence batch exceeds supported bounds")
        replay = verify_priority3_batch(normalized, alerts)
        ordered_events = sorted(normalized, key=lambda e: (e["timestamp"], e["event_id"]))
        ordered_alerts = sorted(replay["verified_alerts"], key=lambda a: (
            a["rule_id"], a["detection_timestamp"], tuple(a["related_event_ids"])
        ))
        events_json, alerts_json = _canonical(ordered_events), _canonical(ordered_alerts)
        if len(events_json.encode()) + len(alerts_json.encode()) > MAX_DOCUMENT_BYTES:
            raise Priority3StoreError("Evidence document exceeds the supported size limit")
        event_digest = _digest("ug-ienabler-ai-shield/priority3-events-v4", ordered_events)
        material = {
            "event_digest": event_digest,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "events": ordered_events,
            "alerts": ordered_alerts,
        }
        evidence_digest = _digest("ug-ienabler-ai-shield/priority3-evidence-v1", material)
        evidence_set_id = "priority3-v1:" + evidence_digest
        from datetime import datetime, timezone
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        path = _path(database_path)
        reader = _connect_readonly(path)
        reader.close()
        writer = sqlite3.connect(path)
        writer.row_factory = sqlite3.Row
        try:
            writer.execute("BEGIN IMMEDIATE")
            _validate_store(writer)
            existing = writer.execute(
                "SELECT evidence_digest FROM priority3_evidence_sets WHERE evidence_set_id=?",
                (evidence_set_id,),
            ).fetchone()
            if existing:
                if existing["evidence_digest"] != evidence_digest:
                    raise Priority3StoreError("Evidence-set identifier collision")
                writer.rollback()
                return {"evidence_set_id": evidence_set_id, "state": "already_present",
                        "event_digest": event_digest, "evidence_digest": evidence_digest}
            writer.execute("""
                INSERT INTO priority3_evidence_sets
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
    except Priority3EvidenceError:
        raise Priority3StoreError("Priority 3 evidence failed deterministic replay") from None
    except (TypeError, ValueError, KeyError, sqlite3.Error):
        raise Priority3StoreError("Priority 3 evidence could not be validated or persisted") from None


def get_priority3_evidence_set(database_path: str | Path, evidence_set_id: str) -> dict[str, Any]:
    """Read one evidence set read-only and validate canonical JSON and digests."""
    if not isinstance(evidence_set_id, str) or not evidence_set_id.startswith("priority3-v1:"):
        raise Priority3StoreError("Evidence-set identifier is invalid")
    connection = _connect_readonly(_path(database_path))
    try:
        _validate_store(connection)
        row = connection.execute(
            "SELECT * FROM priority3_evidence_sets WHERE evidence_set_id=?", (evidence_set_id,)
        ).fetchone()
        if row is None:
            raise Priority3StoreNotFound("Priority 3 evidence set was not found")
        if (row["event_count"] < 1 or row["event_count"] > MAX_EVENTS
                or row["alert_count"] < 0 or row["alert_count"] > MAX_ALERTS
                or len(row["events_json"].encode()) + len(row["alerts_json"].encode()) > MAX_DOCUMENT_BYTES):
            raise Priority3StoreError("Stored evidence bounds are invalid")
        events, alerts = json.loads(row["events_json"]), json.loads(row["alerts_json"])
        if _canonical(events) != row["events_json"] or _canonical(alerts) != row["alerts_json"]:
            raise Priority3StoreError("Stored evidence is not canonical")
        normalized = normalize_v4_events(events)
        if normalized != events or len(events) != row["event_count"] or len(alerts) != row["alert_count"]:
            raise Priority3StoreError("Stored evidence counts or event ordering are invalid")
        event_digest = _digest("ug-ienabler-ai-shield/priority3-events-v4", events)
        material = {"event_digest": event_digest, "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
                    "events": events, "alerts": alerts}
        evidence_digest = _digest("ug-ienabler-ai-shield/priority3-evidence-v1", material)
        if (event_digest != row["event_digest"] or evidence_digest != row["evidence_digest"]
                or evidence_set_id != "priority3-v1:" + evidence_digest):
            raise Priority3StoreError("Stored evidence digest or identity does not match")
        return {"evidence_set_id": evidence_set_id, "created_at": row["created_at"],
                "events": events, "alerts": alerts, "event_digest": event_digest,
                "evidence_digest": evidence_digest}
    except Priority3StoreNotFound:
        raise
    except (json.JSONDecodeError, TypeError, ValueError, KeyError):
        raise Priority3StoreError("Stored Priority 3 evidence is invalid") from None
    finally:
        connection.close()


def verify_priority3_evidence_set(database_path: str | Path, evidence_set_id: str) -> dict[str, Any]:
    """Read-only digest and deterministic replay check; no provenance is implied."""
    try:
        record = get_priority3_evidence_set(database_path, evidence_set_id)
        replay = verify_priority3_batch(record["events"], record["alerts"])
        if replay.get("verified") is not True:
            return {"status": "invalid", "reason": "deterministic_replay_mismatch"}
        return {
            "status": "verified_internal_integrity_and_replay",
            "evidence_set_id": evidence_set_id,
            "event_count": len(record["events"]),
            "alert_count": len(record["alerts"]),
            "event_digest": record["event_digest"],
            "evidence_digest": record["evidence_digest"],
            "verification_method": replay["verification_method"],
            "authenticity": "unavailable",
            "authorization": "unavailable",
            "provenance": "not_established",
        }
    except Priority3StoreNotFound:
        return {"status": "unverifiable", "reason": "evidence_set_not_found"}
    except Priority3StoreError:
        return {"status": "invalid", "reason": "store_or_evidence_invalid",
                "authenticity": "unavailable", "authorization": "unavailable",
                "provenance": "not_established"}


def list_priority3_evidence_sets(database_path: str | Path, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """Return bounded metadata only; listing itself does not verify evidence."""
    if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
        raise Priority3StoreError("Evidence listing bounds are invalid")
    connection = _connect_readonly(_path(database_path))
    try:
        _validate_store(connection)
        rows = connection.execute("""
            SELECT evidence_set_id,created_at,event_count,alert_count,event_digest,evidence_digest
            FROM priority3_evidence_sets ORDER BY created_at,evidence_set_id LIMIT ? OFFSET ?
        """, (limit, offset)).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()
