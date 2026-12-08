"""Durable schema-v4 evidence store for fictional simulated detections.

This store is explicit-path only and never selects or migrates dashboard databases.
Stored digests provide local consistency, not authenticated provenance.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from app.detection_batches import (
    BatchStoreError,
    BATCH_CONTRACT_VERSION,
    BATCH_SCHEMA_VERSION,
    CANONICALIZATION_VERSION as BATCH_CANONICALIZATION_VERSION,
    calculate_batch_digest,
    get_detection_batch,
)
from app.evidence_verifier import (
    DETECTOR_VERSION,
    EVIDENCE_CONTRACT_VERSION,
    _validate_baseline,
    _validate_configuration,
    canonical_evidence_bytes,
    verify_detection_evidence_batch,
)
from app.log_parser import normalize_events
from app.storage import _canonical_sql

EVIDENCE_STORE_SCHEMA_VERSION = 4
EVIDENCE_ENVELOPE_VERSION = "2.0"
EVIDENCE_CANONICALIZATION = "detection-evidence-envelope-json-v2"
CONFIG_CANONICALIZATION = "detection-rule-configuration-json-v1"
BASELINE_CANONICALIZATION = "simulated-detection-baseline-json-v1"
STORE_NAME = "persistent-detection-evidence"
MAX_ENVELOPE_BYTES = 2_000_000
MAX_EVENTS = 20_000
MAX_RECORDS = 2_000
MAX_JSON_DEPTH = 64


class EvidenceStoreError(ValueError):
    """Base error for isolated evidence-store operations."""


class EvidenceStorePathOccupied(EvidenceStoreError):
    """The requested explicit path, marker, or SQLite sidecar already exists."""


class EvidenceStoreIntegrityError(EvidenceStoreError):
    """The evidence store or its persisted content failed verification."""


class EvidenceStoreNotFound(EvidenceStoreError):
    """The requested evidence set does not exist."""


TABLES = {
    "evidence_store_metadata": """CREATE TABLE evidence_store_metadata (
        singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
        store_id TEXT NOT NULL UNIQUE CHECK (length(store_id) = 36),
        schema_version INTEGER NOT NULL CHECK (schema_version = 4),
        store_name TEXT NOT NULL CHECK (store_name = 'persistent-detection-evidence')
    )""",
    "evidence_config_snapshots": """CREATE TABLE evidence_config_snapshots (
        snapshot_id TEXT NOT NULL PRIMARY KEY,
        canonicalization_version TEXT NOT NULL CHECK (canonicalization_version = 'detection-rule-configuration-json-v1'),
        digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
        canonical_json TEXT NOT NULL
    )""",
    "evidence_baseline_snapshots": """CREATE TABLE evidence_baseline_snapshots (
        snapshot_id TEXT NOT NULL PRIMARY KEY,
        canonicalization_version TEXT NOT NULL CHECK (canonicalization_version = 'simulated-detection-baseline-json-v1'),
        digest TEXT NOT NULL CHECK (length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
        canonical_json TEXT NOT NULL
    )""",
    "detection_evidence_sets": """CREATE TABLE detection_evidence_sets (
        evidence_set_id TEXT NOT NULL PRIMARY KEY,
        batch_id TEXT NOT NULL CHECK (length(batch_id) = 36),
        batch_digest TEXT NOT NULL CHECK (length(batch_digest) = 64 AND batch_digest NOT GLOB '*[^0-9a-f]*'),
        config_snapshot_id TEXT NOT NULL REFERENCES evidence_config_snapshots(snapshot_id) ON DELETE RESTRICT,
        baseline_snapshot_id TEXT REFERENCES evidence_baseline_snapshots(snapshot_id) ON DELETE RESTRICT,
        envelope_json TEXT NOT NULL,
        envelope_digest TEXT NOT NULL CHECK (length(envelope_digest) = 64 AND envelope_digest NOT GLOB '*[^0-9a-f]*'),
        created_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('writing', 'finalized'))
    )""",
}
TRIGGERS = {
    "evidence_sets_no_update_finalized": """CREATE TRIGGER evidence_sets_no_update_finalized
        BEFORE UPDATE ON detection_evidence_sets WHEN OLD.state = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized evidence sets are immutable'); END""",
    "evidence_sets_no_delete_finalized": """CREATE TRIGGER evidence_sets_no_delete_finalized
        BEFORE DELETE ON detection_evidence_sets WHEN OLD.state = 'finalized'
        BEGIN SELECT RAISE(ABORT, 'finalized evidence sets are immutable'); END""",
    "config_snapshots_no_update": """CREATE TRIGGER config_snapshots_no_update BEFORE UPDATE ON evidence_config_snapshots
        BEGIN SELECT RAISE(ABORT, 'configuration snapshots are immutable'); END""",
    "config_snapshots_no_delete": """CREATE TRIGGER config_snapshots_no_delete BEFORE DELETE ON evidence_config_snapshots
        BEGIN SELECT RAISE(ABORT, 'configuration snapshots are immutable'); END""",
    "baseline_snapshots_no_update": """CREATE TRIGGER baseline_snapshots_no_update BEFORE UPDATE ON evidence_baseline_snapshots
        BEGIN SELECT RAISE(ABORT, 'baseline snapshots are immutable'); END""",
    "baseline_snapshots_no_delete": """CREATE TRIGGER baseline_snapshots_no_delete BEFORE DELETE ON evidence_baseline_snapshots
        BEGIN SELECT RAISE(ABORT, 'baseline snapshots are immutable'); END""",
    "evidence_sets_finalize_once": """CREATE TRIGGER evidence_sets_finalize_once
        BEFORE UPDATE OF state ON detection_evidence_sets
        WHEN NOT (OLD.state = 'writing' AND NEW.state = 'finalized')
        BEGIN SELECT RAISE(ABORT, 'invalid evidence-set state transition'); END""",
}


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key")
        result[key] = value
    return result


def _validate_json_nesting(serialized: str) -> None:
    """Reject excessive JSON nesting before invoking the recursive JSON parser."""
    if not isinstance(serialized, str):
        raise EvidenceStoreIntegrityError("Evidence envelope JSON is malformed")
    depth = 0
    in_string = False
    escaped = False
    for character in serialized:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise EvidenceStoreIntegrityError("Evidence envelope JSON nesting exceeds the supported limit")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise EvidenceStoreIntegrityError("Evidence envelope JSON is malformed")
    if in_string or depth != 0:
        raise EvidenceStoreIntegrityError("Evidence envelope JSON is malformed")


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        raise EvidenceStoreError("Evidence content cannot be canonically serialized") from None


def _domain_digest(domain: str, version: str, value: Any) -> str:
    payload = (domain + "\0" + version + "\0" + _canonical_json(value)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _snapshot_id(prefix: str, digest: str) -> str:
    return prefix + ":" + digest


def _marker_path(path: Path) -> Path:
    return path.with_name("." + path.name + ".evidence-store-created")


def _occupied(path: Path) -> bool:
    marker = _marker_path(path)
    sidecars = [Path(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")]
    return any(item.exists() or item.is_symlink() for item in (path, marker, *sidecars))


def _expected_objects() -> tuple[dict[str, str], dict[str, str]]:
    return TABLES, TRIGGERS


def create_fresh_evidence_database(database_path: str | Path) -> Path:
    """Exclusively create a new schema-v4 database at an explicit unused path."""
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise EvidenceStoreError("An explicit local evidence database path is required")
    path = Path(database_path).expanduser()
    if _occupied(path):
        raise EvidenceStorePathOccupied("The requested evidence database path is already occupied")
    connection = None
    marker_fd = None
    marker_identity = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        marker = _marker_path(path)
        marker_fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        marker_identity = os.fstat(marker_fd)
        sidecars = [Path(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")]
        if path.exists() or path.is_symlink() or any(item.exists() or item.is_symlink() for item in sidecars):
            raise EvidenceStorePathOccupied("A database or SQLite sidecar appeared during setup")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(fd)
        store_id = str(uuid.uuid4())
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise sqlite3.DatabaseError("Foreign-key enforcement unavailable")
        with connection:
            for ddl in TABLES.values():
                connection.execute(ddl)
            for ddl in TRIGGERS.values():
                connection.execute(ddl)
            connection.execute(
                "INSERT INTO evidence_store_metadata VALUES (1, ?, ?, ?)",
                (store_id, EVIDENCE_STORE_SCHEMA_VERSION, STORE_NAME),
            )
        connection.execute("PRAGMA user_version = 4")
        with os.fdopen(marker_fd, "w", encoding="utf-8", newline="\n") as handle:
            marker_fd = None
            json.dump({"store_id": store_id, "schema_version": 4, "store": STORE_NAME},
                      handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        verify_evidence_database(path)
        return path
    except EvidenceStoreError:
        raise
    except (OSError, sqlite3.Error, TypeError, ValueError):
        raise EvidenceStoreError("Could not create the fresh evidence database") from None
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
                    current = _marker_path(path).lstat()
                    if (current.st_dev, current.st_ino) == (marker_identity.st_dev, marker_identity.st_ino):
                        _marker_path(path).unlink()
                except OSError:
                    pass


def _connect(database_path: str | Path, read_only: bool = False) -> sqlite3.Connection:
    verify_evidence_database(database_path)
    path = Path(database_path).expanduser().resolve()
    uri = path.as_uri() + ("?mode=ro" if read_only else "")
    connection = sqlite3.connect(uri, uri=read_only, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        connection.close()
        raise EvidenceStoreIntegrityError("Evidence database foreign keys are unavailable")
    if read_only:
        connection.execute("PRAGMA query_only = ON")
    return connection


def verify_evidence_database(database_path: str | Path) -> None:
    """Read-only verify marker, exact schema, store identity and SQLite integrity."""
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise EvidenceStoreError("An explicit evidence database path is required")
    path = Path(database_path).expanduser()
    marker = _marker_path(path)
    connection = None
    try:
        if not path.is_file() or path.is_symlink() or not marker.is_file() or marker.is_symlink():
            raise ValueError("Evidence database or marker missing")
        if marker.stat().st_size > 4096:
            raise ValueError("Evidence marker oversized")
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        store_id = marker_data.get("store_id") if isinstance(marker_data, dict) else None
        if (not isinstance(store_id, str) or str(uuid.UUID(store_id)) != store_id
                or marker_data.get("schema_version") != 4 or marker_data.get("store") != STORE_NAME
                or type(marker_data.get("schema_version")) is not int):
            raise ValueError("Evidence marker invalid")
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        connection.execute("PRAGMA query_only = ON")
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("SQLite quick_check failed")
        tables, triggers = _expected_objects()
        actual_tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if actual_tables != set(tables):
            raise ValueError("Evidence table set mismatch")
        for name, ddl in tables.items():
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
            if row is None or _canonical_sql(row[0]) != _canonical_sql(ddl):
                raise ValueError("Evidence table definition mismatch")
        actual_triggers = {row[0]: row[1] for row in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='trigger'")}
        if set(actual_triggers) != set(triggers):
            raise ValueError("Evidence trigger set mismatch")
        for name, ddl in triggers.items():
            if _canonical_sql(actual_triggers[name]) != _canonical_sql(ddl):
                raise ValueError("Evidence trigger definition mismatch")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("Evidence foreign-key check failed")
        metadata = connection.execute("SELECT store_id, schema_version, store_name FROM evidence_store_metadata WHERE singleton=1").fetchone()
        if metadata is None or tuple(metadata) != (store_id, 4, STORE_NAME):
            raise ValueError("Evidence marker and metadata disagree")
        if connection.execute("PRAGMA user_version").fetchone()[0] != 4:
            raise ValueError("Evidence user_version mismatch")
    except (OSError, sqlite3.Error, TypeError, ValueError, json.JSONDecodeError, AttributeError):
        raise EvidenceStoreIntegrityError("Evidence database identity, schema, or integrity could not be verified") from None
    finally:
        if connection is not None:
            connection.close()


def _make_envelope(batch_id: str, batch_digest: str, events: list[dict[str, Any]],
                   evidence_records: list[dict[str, Any]], configuration: dict[str, Any],
                   baselines: Any) -> dict[str, Any]:
    config_digest = _domain_digest("ug-ienabler-ai-shield/configuration", CONFIG_CANONICALIZATION, configuration)
    config_id = _snapshot_id("config-v1", config_digest)
    baseline_digest = _domain_digest("ug-ienabler-ai-shield/baseline", BASELINE_CANONICALIZATION, baselines)
    baseline_id = _snapshot_id("baseline-v1", baseline_digest)
    baseline_binding = {
        "schema_version": 1,
        "canonicalization_version": BASELINE_CANONICALIZATION,
        "snapshot_id": baseline_id,
        "digest": baseline_digest,
        "content": baselines,
    }
    ordered_events = sorted(events, key=lambda item: (item["timestamp"], item["event_id"]))
    envelope = {
        "contract": {
            "evidence_envelope_version": EVIDENCE_ENVELOPE_VERSION,
            "canonicalization_version": EVIDENCE_CANONICALIZATION,
            "detector_version": DETECTOR_VERSION,
        },
        "decision": {
            "rule_ids": sorted({record["rule_id"] for record in evidence_records}),
            "record_count": len(evidence_records),
        },
        "batch_binding": {
            "batch_id": batch_id,
            "batch_contract_version": BATCH_CONTRACT_VERSION,
            "batch_schema_version": BATCH_SCHEMA_VERSION,
            "canonicalization_version": BATCH_CANONICALIZATION_VERSION,
            "event_digest_algorithm": "sha256",
            "event_digest": batch_digest,
        },
        "event_snapshot": {"event_count": len(ordered_events), "events": ordered_events},
        "configuration_binding": {
            "schema_version": 1,
            "canonicalization_version": CONFIG_CANONICALIZATION,
            "snapshot_id": config_id,
            "digest": config_digest,
            "content": configuration,
        },
        "baseline_binding": baseline_binding,
        "evidence_records": evidence_records,
    }
    envelope["evidence_digest"] = _domain_digest(
        "ug-ienabler-ai-shield/evidence-envelope", EVIDENCE_CANONICALIZATION, envelope
    )
    return envelope


def _validate_envelope(envelope: Any) -> None:
    fields = {"contract", "decision", "batch_binding", "event_snapshot",
              "configuration_binding", "baseline_binding", "evidence_records", "evidence_digest"}
    if not isinstance(envelope, dict) or set(envelope) != fields:
        raise EvidenceStoreIntegrityError("Evidence v2 envelope fields are invalid")
    if envelope["contract"] != {
        "evidence_envelope_version": EVIDENCE_ENVELOPE_VERSION,
        "canonicalization_version": EVIDENCE_CANONICALIZATION,
        "detector_version": DETECTOR_VERSION,
    }:
        raise EvidenceStoreIntegrityError("Evidence v2 contract version is unsupported")
    if not isinstance(envelope["evidence_records"], list) or not 0 <= len(envelope["evidence_records"]) <= MAX_RECORDS:
        raise EvidenceStoreIntegrityError("Evidence record count is outside supported limits")
    if not isinstance(envelope["event_snapshot"], dict) or set(envelope["event_snapshot"]) != {"event_count", "events"}:
        raise EvidenceStoreIntegrityError("Evidence event snapshot is malformed")
    events = envelope["event_snapshot"]["events"]
    if (not isinstance(events, list) or len(events) > MAX_EVENTS
            or type(envelope["event_snapshot"]["event_count"]) is not int
            or envelope["event_snapshot"]["event_count"] != len(events)):
        raise EvidenceStoreIntegrityError("Evidence event snapshot count is invalid")
    normalized_events = normalize_events(events)
    if normalized_events != sorted(normalized_events, key=lambda item: (item["timestamp"], item["event_id"])):
        raise EvidenceStoreIntegrityError("Evidence events are not in canonical batch order")
    if any(event["simulated"] is not True for event in normalized_events):
        raise EvidenceStoreIntegrityError("Evidence store accepts simulated events only")
    if (not isinstance(envelope["decision"], dict)
            or type(envelope["decision"].get("record_count")) is not int
            or envelope["decision"] != {
                "rule_ids": sorted({r.get("rule_id") for r in envelope["evidence_records"] if isinstance(r, dict)}),
                "record_count": len(envelope["evidence_records"]),
            }):
        raise EvidenceStoreIntegrityError("Evidence decision summary is inconsistent")
    batch = envelope["batch_binding"]
    if not isinstance(batch, dict) or set(batch) != {
        "batch_id", "batch_contract_version", "batch_schema_version",
        "canonicalization_version", "event_digest_algorithm", "event_digest"
    }:
        raise EvidenceStoreIntegrityError("Batch binding is malformed")
    if (type(batch["batch_contract_version"]) is not int or batch["batch_contract_version"] != 1
            or type(batch["batch_schema_version"]) is not int or batch["batch_schema_version"] != 3
            or batch["canonicalization_version"] != BATCH_CANONICALIZATION_VERSION
            or batch["event_digest_algorithm"] != "sha256"
            or not isinstance(batch["event_digest"], str)
            or len(batch["event_digest"]) != 64
            or any(ch not in "0123456789abcdef" for ch in batch["event_digest"])):
        raise EvidenceStoreIntegrityError("Batch binding version is unsupported")
    try:
        batch_id = str(uuid.UUID(batch["batch_id"]))
    except (ValueError, TypeError, AttributeError):
        raise EvidenceStoreIntegrityError("Batch ID is invalid") from None
    if batch_id != batch["batch_id"]:
        raise EvidenceStoreIntegrityError("Batch ID is not canonical")
    config = envelope["configuration_binding"]
    if not isinstance(config, dict) or set(config) != {"schema_version", "canonicalization_version", "snapshot_id", "digest", "content"}:
        raise EvidenceStoreIntegrityError("Configuration binding is malformed")
    if type(config["schema_version"]) is not int or config["schema_version"] != 1 or config["canonicalization_version"] != CONFIG_CANONICALIZATION:
        raise EvidenceStoreIntegrityError("Configuration version is unsupported")
    validated_config = _validate_configuration(config["content"])
    if validated_config != config["content"]:
        raise EvidenceStoreIntegrityError("Configuration snapshot is not canonical")
    expected_config_digest = _domain_digest("ug-ienabler-ai-shield/configuration", CONFIG_CANONICALIZATION, config["content"])
    if config["digest"] != expected_config_digest or config["snapshot_id"] != _snapshot_id("config-v1", expected_config_digest):
        raise EvidenceStoreIntegrityError("Configuration snapshot digest mismatch")
    baseline = envelope["baseline_binding"]
    if not isinstance(baseline, dict) or set(baseline) != {"schema_version", "canonicalization_version", "snapshot_id", "digest", "content"}:
        raise EvidenceStoreIntegrityError("Baseline binding is malformed")
    if type(baseline["schema_version"]) is not int or baseline["schema_version"] != 1 or baseline["canonicalization_version"] != BASELINE_CANONICALIZATION:
        raise EvidenceStoreIntegrityError("Baseline version is unsupported")
    _validate_baseline(baseline["content"], config["content"]["AUTH-003"]["baseline_version"])
    expected_baseline_digest = _domain_digest("ug-ienabler-ai-shield/baseline", BASELINE_CANONICALIZATION, baseline["content"])
    if baseline["digest"] != expected_baseline_digest or baseline["snapshot_id"] != _snapshot_id("baseline-v1", expected_baseline_digest):
        raise EvidenceStoreIntegrityError("Baseline snapshot digest mismatch")
    expected_digest = _domain_digest(
        "ug-ienabler-ai-shield/evidence-envelope", EVIDENCE_CANONICALIZATION,
        {key: value for key, value in envelope.items() if key != "evidence_digest"},
    )
    if envelope["evidence_digest"] != expected_digest:
        raise EvidenceStoreIntegrityError("Evidence envelope digest mismatch")


def persist_detection_evidence_set(database_path: str | Path, batch_database_path: str | Path,
                                   batch_id: str, evidence_records: Any,
                                   configuration: Any, baselines: Any) -> dict[str, Any]:
    """Persist a complete replayable evidence set after checking its schema-v3 source batch."""
    from app.detection_batches import _canonical_batch_id

    canonical_id = _canonical_batch_id(batch_id)
    batch = get_detection_batch(batch_database_path, canonical_id)
    events = normalize_events(batch["events"])
    if not isinstance(evidence_records, (list, tuple)) or not 0 <= len(evidence_records) <= MAX_RECORDS:
        raise EvidenceStoreError("A bounded complete evidence-record list is required")
    if len(events) > MAX_EVENTS:
        raise EvidenceStoreError("Batch event count exceeds the evidence-store limit")
    config = _validate_configuration(configuration)
    _validate_baseline(baselines, config["AUTH-003"]["baseline_version"])
    replay = verify_detection_evidence_batch(events, evidence_records, config, baselines)
    if replay.get("replay_status") != "matched":
        raise EvidenceStoreError("Evidence does not independently replay against the supplied batch context")
    source_digest = calculate_batch_digest(canonical_id, events)
    if source_digest != batch["event_digest"]:
        raise EvidenceStoreError("Source batch digest changed during evidence preparation")
    canonical_records = sorted(
        list(evidence_records),
        key=lambda record: (record["rule_id"], record["detected_at"], record["scope"]["id"], record["event_refs"]),
    )
    envelope = _make_envelope(canonical_id, source_digest, events, canonical_records, config, baselines)
    _validate_envelope(envelope)
    envelope_json = _canonical_json(envelope)
    if len(envelope_json.encode("utf-8")) > MAX_ENVELOPE_BYTES:
        raise EvidenceStoreError("Evidence envelope exceeds the supported size limit")
    config_json = _canonical_json(config)
    config_digest = envelope["configuration_binding"]["digest"]
    config_id = envelope["configuration_binding"]["snapshot_id"]
    baseline_binding = envelope["baseline_binding"]
    baseline_json = _canonical_json(baseline_binding["content"]) if baseline_binding else None
    baseline_digest = baseline_binding["digest"] if baseline_binding else None
    baseline_id = baseline_binding["snapshot_id"] if baseline_binding else None
    envelope_digest = envelope["evidence_digest"]
    evidence_set_id = "evidence-v2:" + envelope_digest
    connection = _connect(database_path)
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute("SELECT envelope_digest FROM detection_evidence_sets WHERE evidence_set_id=?", (evidence_set_id,)).fetchone()
        if existing is not None:
            if existing["envelope_digest"] != envelope_digest:
                raise EvidenceStoreIntegrityError("Evidence-set identifier collision")
            connection.rollback()
            return {"evidence_set_id": evidence_set_id, "batch_id": canonical_id,
                    "evidence_digest": envelope_digest, "state": "already_present"}
        connection.execute(
            "INSERT OR IGNORE INTO evidence_config_snapshots VALUES (?, ?, ?, ?)",
            (config_id, CONFIG_CANONICALIZATION, config_digest, config_json),
        )
        stored_config = connection.execute("SELECT digest, canonical_json FROM evidence_config_snapshots WHERE snapshot_id=?", (config_id,)).fetchone()
        if stored_config is None or (stored_config["digest"], stored_config["canonical_json"]) != (config_digest, config_json):
            raise EvidenceStoreIntegrityError("Conflicting configuration snapshot content")
        if baseline_binding:
            connection.execute(
                "INSERT OR IGNORE INTO evidence_baseline_snapshots VALUES (?, ?, ?, ?)",
                (baseline_id, BASELINE_CANONICALIZATION, baseline_digest, baseline_json),
            )
            stored_baseline = connection.execute("SELECT digest, canonical_json FROM evidence_baseline_snapshots WHERE snapshot_id=?", (baseline_id,)).fetchone()
            if stored_baseline is None or (stored_baseline["digest"], stored_baseline["canonical_json"]) != (baseline_digest, baseline_json):
                raise EvidenceStoreIntegrityError("Conflicting baseline snapshot content")
        from datetime import datetime, timezone
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        connection.execute(
            """INSERT INTO detection_evidence_sets
            (evidence_set_id, batch_id, batch_digest, config_snapshot_id, baseline_snapshot_id,
             envelope_json, envelope_digest, created_at, state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'writing')""",
            (evidence_set_id, canonical_id, source_digest, config_id, baseline_id,
             envelope_json, envelope_digest, created_at),
        )
        connection.execute("UPDATE detection_evidence_sets SET state='finalized' WHERE evidence_set_id=?", (evidence_set_id,))
        connection.commit()
        return {"evidence_set_id": evidence_set_id, "batch_id": canonical_id,
                "evidence_digest": envelope_digest, "state": "finalized"}
    except EvidenceStoreError:
        connection.rollback()
        raise
    except sqlite3.IntegrityError:
        connection.rollback()
        raise EvidenceStoreError("Evidence set or snapshot conflicts with persisted content") from None
    except sqlite3.Error:
        connection.rollback()
        raise EvidenceStoreError("Could not atomically persist the evidence set") from None
    finally:
        connection.close()


def get_detection_evidence_set(database_path: str | Path, evidence_set_id: str) -> dict[str, Any]:
    """Return a stored envelope only after validating its local schema and digest structure."""
    connection = _connect(database_path, read_only=True)
    try:
        row = connection.execute("SELECT * FROM detection_evidence_sets WHERE evidence_set_id=?", (evidence_set_id,)).fetchone()
        if row is None:
            raise EvidenceStoreNotFound("The requested evidence set was not found")
        if row["state"] != "finalized":
            raise EvidenceStoreIntegrityError("Evidence set is not finalized")
        if row["envelope_json"] is None or len(row["envelope_json"].encode("utf-8")) > MAX_ENVELOPE_BYTES:
            raise EvidenceStoreIntegrityError("Evidence envelope is missing or oversized")
        _validate_json_nesting(row["envelope_json"])
        try:
            envelope = json.loads(
                row["envelope_json"],
                object_pairs_hook=_unique_pairs,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid JSON constant")),
            )
        except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
            raise EvidenceStoreIntegrityError("Evidence envelope JSON is malformed") from None
        _validate_envelope(envelope)
        if _canonical_json(envelope) != row["envelope_json"]:
            raise EvidenceStoreIntegrityError("Evidence envelope is not stored in canonical form")
        if (row["evidence_set_id"] != "evidence-v2:" + envelope["evidence_digest"]
                or row["batch_id"] != envelope["batch_binding"]["batch_id"]
                or row["batch_digest"] != envelope["batch_binding"]["event_digest"]
                or row["config_snapshot_id"] != envelope["configuration_binding"]["snapshot_id"]
                or row["baseline_snapshot_id"] != (envelope["baseline_binding"]["snapshot_id"] if envelope["baseline_binding"] else None)
                or row["envelope_digest"] != envelope["evidence_digest"]):
            raise EvidenceStoreIntegrityError("Evidence row bindings disagree with the envelope")
        config_row = connection.execute("SELECT * FROM evidence_config_snapshots WHERE snapshot_id=?", (row["config_snapshot_id"],)).fetchone()
        if (config_row is None or config_row["canonical_json"] != _canonical_json(envelope["configuration_binding"]["content"]) or config_row["digest"] != envelope["configuration_binding"]["digest"] or config_row["canonicalization_version"] != CONFIG_CANONICALIZATION):
            raise EvidenceStoreIntegrityError("Persisted configuration snapshot is missing or changed")
        if row["baseline_snapshot_id"]:
            baseline_row = connection.execute("SELECT * FROM evidence_baseline_snapshots WHERE snapshot_id=?", (row["baseline_snapshot_id"],)).fetchone()
            if (baseline_row is None or baseline_row["canonical_json"] != _canonical_json(envelope["baseline_binding"]["content"]) or baseline_row["digest"] != envelope["baseline_binding"]["digest"] or baseline_row["canonicalization_version"] != BASELINE_CANONICALIZATION):
                raise EvidenceStoreIntegrityError("Persisted baseline snapshot is missing or changed")
        return envelope
    finally:
        connection.close()


def verify_detection_evidence_set(database_path: str | Path, evidence_set_id: str,
                                  batch_database_path: str | Path | None = None) -> dict[str, Any]:
    """Read-only verify snapshots, batch digest, evidence digest and independent replay."""
    try:
        envelope = get_detection_evidence_set(database_path, evidence_set_id)
        events = normalize_events(envelope["event_snapshot"]["events"])
        batch_id = envelope["batch_binding"]["batch_id"]
        calculated_batch_digest = calculate_batch_digest(batch_id, events)
        if calculated_batch_digest != envelope["batch_binding"]["event_digest"]:
            return {"status": "invalid", "replay_status": "not_run",
                    "event_batch_integrity": "mismatch", "evidence_integrity": "matched",
                    "authenticity": "unavailable", "authorization": "unavailable",
                    "provenance": "not_established", "reason_codes": ["EVENT_BATCH_DIGEST_MISMATCH"]}
        external = "not_requested"
        if batch_database_path is not None:
            try:
                source = get_detection_batch(batch_database_path, batch_id)
                source_events = normalize_events(source["events"])
                if source["event_digest"] != calculated_batch_digest or source_events != events:
                    return {"status": "invalid", "replay_status": "not_run",
                            "event_batch_integrity": "mismatch", "external_batch_comparison": "mismatch",
                            "evidence_integrity": "matched", "authenticity": "unavailable",
                            "authorization": "unavailable", "provenance": "not_established",
                            "reason_codes": ["EXTERNAL_BATCH_MISMATCH"]}
                external = "matched"
            except BatchStoreError:
                # Only expected batch-store availability/integrity failures make
                # this optional comparison unavailable. Unexpected exceptions
                # must remain visible to callers instead of being misclassified.
                external = "unavailable"
        baseline = envelope["baseline_binding"]["content"] if envelope["baseline_binding"] else None
        replay = verify_detection_evidence_batch(
            events, envelope["evidence_records"],
            envelope["configuration_binding"]["content"], baseline,
        )
        if replay.get("replay_status") != "matched":
            return {"status": "invalid" if replay.get("status") == "invalid" else "unverifiable",
                    "replay_status": replay.get("replay_status"),
                    "event_batch_integrity": "matched", "evidence_integrity": "matched",
                    "configuration_integrity": "matched",
                    "baseline_integrity": "matched",
                    "external_batch_comparison": external,
                    "authenticity": "unavailable", "authorization": "unavailable",
                    "provenance": "not_established", "reason_codes": replay.get("reason_codes", [])}
        return {"status": "verified_replay_internal_digests_only",
                "replay_status": "matched", "event_batch_integrity": "matched",
                "evidence_integrity": "matched", "configuration_integrity": "matched",
                "baseline_integrity": "matched" if baseline is not None else "not_applicable",
                "external_batch_comparison": external, "authenticity": "unavailable",
                "authorization": "unavailable", "provenance": "not_established",
                "evidence_set_id": evidence_set_id, "batch_id": batch_id,
                "record_count": len(envelope["evidence_records"]),
                "event_count": len(events), "evidence_digest": envelope["evidence_digest"]}
    except EvidenceStoreNotFound:
        return {"status": "unverifiable", "reason_codes": ["EVIDENCE_SET_NOT_FOUND"]}
    except EvidenceStoreError:
        return {"status": "invalid", "reason_codes": ["EVIDENCE_STORE_OR_CONTENT_INVALID"],
                "authenticity": "unavailable", "authorization": "unavailable",
                "provenance": "not_established"}
    except (TypeError, ValueError, KeyError, OverflowError):
        return {"status": "unverifiable", "reason_codes": ["EVIDENCE_VERIFICATION_CONTEXT_INVALID"]}


def list_detection_evidence_sets(database_path: str | Path, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    """List bounded evidence-set metadata; listing does not verify evidence."""
    if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
        raise EvidenceStoreError("Evidence listing bounds are invalid")
    connection = _connect(database_path, read_only=True)
    try:
        rows = connection.execute(
            """SELECT evidence_set_id, batch_id, batch_digest, created_at, state
               FROM detection_evidence_sets ORDER BY created_at, evidence_set_id LIMIT ? OFFSET ?""",
            (limit, offset),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()
