"""Isolated schema-v4 persistence for offline simulated detection evidence.

This store is separate from dashboard schema v2 and batch schema v3. It
captures exact events and explicit decision context for historical replay.
Stored hashes provide consistency checks, not authenticity or provenance.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from app.detection_batches import (
    BATCH_CONTRACT_VERSION,
    BATCH_SCHEMA_VERSION,
    BatchStoreError,
    CANONICALIZATION_VERSION as BATCH_CANONICALIZATION_VERSION,
    calculate_batch_digest,
    get_detection_batch,
    verify_batch_database,
)
from app.evidence_verifier import (
    DETECTOR_VERSION,
    build_detection_evidence,
    verify_detection_evidence_batch,
)

EVIDENCE_STORE_SCHEMA_VERSION = 4
EVIDENCE_ENVELOPE_VERSION = "2.0"
EVIDENCE_CANONICALIZATION_VERSION = "detection-evidence-envelope-json-v2"
CONFIG_CANONICALIZATION_VERSION = "detection-rule-configuration-json-v1"
BASELINE_CANONICALIZATION_VERSION = "simulated-detection-baseline-json-v1"
_STORE_NAME = "independent-detection-evidence"
_MAX_EVENTS = 10000
_MAX_EVIDENCE_RECORDS = 1000
_MAX_ENVELOPE_BYTES = 8_000_000


class EvidenceStoreError(RuntimeError):
    """Evidence-store operation failed safely."""


class EvidenceStorePathOccupied(EvidenceStoreError):
    """The explicit evidence-store path or a related file already exists."""


TABLES = {
    "evidence_store_metadata": """CREATE TABLE evidence_store_metadata (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        store_id TEXT NOT NULL UNIQUE CHECK (length(store_id) = 36),
        schema_version INTEGER NOT NULL CHECK (schema_version = 4),
        store_name TEXT NOT NULL CHECK (store_name = 'independent-detection-evidence')
    )""",
    "evidence_config_snapshots": """CREATE TABLE evidence_config_snapshots (
        snapshot_id TEXT NOT NULL PRIMARY KEY CHECK (length(snapshot_id) = 64),
        canonicalization_version TEXT NOT NULL CHECK (canonicalization_version = 'detection-rule-configuration-json-v1'),
        content_digest TEXT NOT NULL CHECK (length(content_digest) = 64),
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) <= 65536)
    )""",
    "evidence_baseline_snapshots": """CREATE TABLE evidence_baseline_snapshots (
        snapshot_id TEXT NOT NULL PRIMARY KEY CHECK (length(snapshot_id) = 64),
        canonicalization_version TEXT NOT NULL CHECK (canonicalization_version = 'simulated-detection-baseline-json-v1'),
        content_digest TEXT NOT NULL CHECK (length(content_digest) = 64),
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) <= 65536)
    )""",
    "evidence_event_snapshots": """CREATE TABLE evidence_event_snapshots (
        batch_id TEXT NOT NULL PRIMARY KEY CHECK (length(batch_id) = 36),
        batch_digest TEXT NOT NULL CHECK (length(batch_digest) = 64),
        event_count INTEGER NOT NULL CHECK (event_count BETWEEN 0 AND 10000),
        canonicalization_version TEXT NOT NULL CHECK (canonicalization_version = 'sim-event-batch-json-v1'),
        canonical_json TEXT NOT NULL CHECK (length(canonical_json) <= 8000000)
    )""",
    "detection_evidence_sets": """CREATE TABLE detection_evidence_sets (
        evidence_set_id TEXT NOT NULL PRIMARY KEY CHECK (length(evidence_set_id) = 64),
        envelope_version TEXT NOT NULL CHECK (envelope_version = '2.0'),
        batch_id TEXT NOT NULL UNIQUE REFERENCES evidence_event_snapshots(batch_id) ON DELETE RESTRICT,
        batch_digest TEXT NOT NULL CHECK (length(batch_digest) = 64),
        config_snapshot_id TEXT NOT NULL REFERENCES evidence_config_snapshots(snapshot_id) ON DELETE RESTRICT,
        baseline_snapshot_id TEXT REFERENCES evidence_baseline_snapshots(snapshot_id) ON DELETE RESTRICT,
        canonical_envelope TEXT NOT NULL CHECK (length(canonical_envelope) <= 8000000),
        evidence_digest TEXT NOT NULL CHECK (length(evidence_digest) = 64),
        created_at TEXT NOT NULL CHECK (length(created_at) = 20)
    )""",
}

TRIGGERS = {}
for _table in TABLES:
    TRIGGERS[f"{_table}_no_update"] = f"""CREATE TRIGGER {_table}_no_update
        BEFORE UPDATE ON {_table}
        BEGIN SELECT RAISE(ABORT, 'evidence store records are immutable'); END"""
    TRIGGERS[f"{_table}_no_delete"] = f"""CREATE TRIGGER {_table}_no_delete
        BEFORE DELETE ON {_table}
        BEGIN SELECT RAISE(ABORT, 'evidence store records are immutable'); END"""


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise ValueError("Evidence content is not canonically serializable") from None


def _snapshot(value: Any, domain: str) -> tuple[str, str, str]:
    raw = _canonical({"domain": domain, "content": value})
    digest = hashlib.sha256(raw).hexdigest()
    return digest, digest, _canonical(value).decode("utf-8")


def _envelope_digest(envelope: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in envelope.items() if key != "evidence_digest"}
    return hashlib.sha256(_canonical(unsigned)).hexdigest()


def evidence_marker_path(database_path: str | Path) -> Path:
    path = Path(database_path)
    return path.with_name(f".{path.name}.evidence-store-created")


def create_fresh_evidence_database(database_path: str | Path) -> Path:
    """Exclusively create schema v4 at a caller-selected unused path."""
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise EvidenceStoreError("An explicit evidence database path is required")
    path = Path(database_path).expanduser()
    marker = evidence_marker_path(path)
    sidecars = [Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal")]
    candidates = (path, marker, *sidecars)
    if any(item.exists() or item.is_symlink() for item in candidates):
        raise EvidenceStorePathOccupied("The requested evidence-store path is occupied")
    marker_fd = None
    connection = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        marker_fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        if any(item.exists() or item.is_symlink() for item in (path, *sidecars)):
            raise EvidenceStorePathOccupied("Evidence-store path became occupied during setup")
        db_fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(db_fd)
        store_id = str(uuid.uuid4())
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise sqlite3.DatabaseError("Foreign-key enforcement unavailable")
        with connection:
            for statement in TABLES.values():
                connection.execute(statement)
            for statement in TRIGGERS.values():
                connection.execute(statement)
            connection.execute(
                "INSERT INTO evidence_store_metadata VALUES (1, ?, ?, ?)",
                (store_id, EVIDENCE_STORE_SCHEMA_VERSION, _STORE_NAME),
            )
        connection.execute(f"PRAGMA user_version = {EVIDENCE_STORE_SCHEMA_VERSION}")
        with os.fdopen(marker_fd, "w", encoding="utf-8", newline="\n") as handle:
            marker_fd = None
            json.dump({"store_id": store_id, "schema_version": 4, "store": _STORE_NAME},
                      handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        verify_evidence_database(path)
        return path
    except EvidenceStorePathOccupied:
        raise
    except (OSError, sqlite3.Error, TypeError, ValueError):
        raise EvidenceStoreError("Could not create a fresh evidence store") from None
    finally:
        if connection is not None:
            connection.close()
        if marker_fd is not None:
            os.close(marker_fd)


def _readonly_connection(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def verify_evidence_database(database_path: str | Path) -> None:
    """Verify marker, exact schema, triggers, metadata and SQLite integrity."""
    if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
        raise EvidenceStoreError("An explicit evidence database path is required")
    path = Path(database_path).expanduser()
    marker = evidence_marker_path(path)
    connection = None
    try:
        if not path.is_file() or path.is_symlink() or not marker.is_file() or marker.is_symlink():
            raise ValueError("Evidence store or marker is missing")
        if marker.stat().st_size > 4096:
            raise ValueError("Evidence marker is oversized")
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        store_id = marker_data.get("store_id") if isinstance(marker_data, dict) else None
        if (not isinstance(store_id, str) or str(uuid.UUID(store_id)) != store_id
                or marker_data.get("schema_version") != 4 or marker_data.get("store") != _STORE_NAME):
            raise ValueError("Evidence marker is unsupported")
        connection = _readonly_connection(path)
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("SQLite quick_check failed")
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables != set(TABLES):
            raise ValueError("Evidence table set differs from schema v4")
        for name, expected in TABLES.items():
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
            if row is None or " ".join(row[0].split()) != " ".join(expected.split()):
                raise ValueError("Evidence table definition differs from schema v4")
        triggers = {row[0]: row[1] for row in connection.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='trigger'")}
        if set(triggers) != set(TRIGGERS):
            raise ValueError("Evidence trigger set differs from schema v4")
        for name, expected in TRIGGERS.items():
            if " ".join(triggers[name].split()) != " ".join(expected.split()):
                raise ValueError("Evidence trigger definition differs from schema v4")
        metadata = connection.execute("SELECT * FROM evidence_store_metadata WHERE singleton=1").fetchone()
        if metadata is None or metadata["store_id"] != store_id or metadata["schema_version"] != 4 or metadata["store_name"] != _STORE_NAME:
            raise ValueError("Evidence marker and database identity differ")
        if connection.execute("PRAGMA user_version").fetchone()[0] != 4:
            raise ValueError("Evidence SQLite user_version differs")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("Evidence foreign-key check failed")
    except (OSError, sqlite3.Error, TypeError, ValueError, KeyError):
        raise EvidenceStoreError("Evidence database verification failed") from None
    finally:
        if connection is not None:
            connection.close()


def persist_detection_evidence_set(
    evidence_database_path: str | Path,
    batch_database_path: str | Path,
    batch_id: str,
    configuration: Any,
    baselines: Any,
) -> dict[str, Any]:
    """Capture one verified v3 batch and its exact decision context atomically."""
    from app.detection_batches import _canonical_batch_id

    canonical_id = _canonical_batch_id(batch_id)
    verify_batch_database(batch_database_path)
    batch = get_detection_batch(batch_database_path, canonical_id)
    events = batch["events"]
    if len(events) > _MAX_EVENTS:
        raise ValueError("Batch exceeds the evidence event limit")
    evidence = build_detection_evidence(events, configuration, baselines)
    if len(evidence) > _MAX_EVIDENCE_RECORDS:
        raise ValueError("Evidence set exceeds the record limit")
    config_id, config_digest, config_json = _snapshot(
        configuration, "ug-ienabler-ai-shield/configuration/v1")
    uses_baseline = True  # AUTH-003 baseline is required to replay the complete six-rule decision context.
    baseline_id = baseline_digest = baseline_json = None
    if uses_baseline:
        baseline_id, baseline_digest, baseline_json = _snapshot(
            baselines, "ug-ienabler-ai-shield/baseline/v1")
    event_json = _canonical(sorted(events, key=lambda item: (item["timestamp"], item["event_id"]))).decode("utf-8")
    envelope = {
        "contract": {
            "evidence_envelope_version": EVIDENCE_ENVELOPE_VERSION,
            "evidence_canonicalization_version": EVIDENCE_CANONICALIZATION_VERSION,
            "domain": "ug-ienabler-ai-shield/detection-evidence-envelope/v2",
            "detector_version": DETECTOR_VERSION,
        },
        "decision": {"decision_set": "complete_batch", "evidence_record_count": len(evidence)},
        "batch_binding": {
            "batch_id": canonical_id,
            "batch_contract_version": BATCH_CONTRACT_VERSION,
            "batch_schema_version": BATCH_SCHEMA_VERSION,
            "batch_canonicalization_version": BATCH_CANONICALIZATION_VERSION,
            "event_digest": batch["event_digest"],
        },
        "event_snapshot": {"event_count": len(events), "events": json.loads(event_json)},
        "configuration_binding": {
            "canonicalization_version": CONFIG_CANONICALIZATION_VERSION,
            "snapshot_id": config_id, "digest": config_digest,
            "configuration": json.loads(config_json),
        },
        "baseline_binding": None if not uses_baseline else {
            "canonicalization_version": BASELINE_CANONICALIZATION_VERSION,
            "snapshot_id": baseline_id, "digest": baseline_digest,
            "baseline": json.loads(baseline_json),
        },
        "evidence_records": evidence,
    }
    digest = _envelope_digest(envelope)
    envelope["evidence_digest"] = digest
    serialized = _canonical(envelope).decode("utf-8")
    if len(serialized.encode("utf-8")) > _MAX_ENVELOPE_BYTES:
        raise ValueError("Evidence envelope exceeds the size limit")
    if calculate_batch_digest(canonical_id, events) != batch["event_digest"]:
        raise EvidenceStoreError("Source batch digest changed during evidence capture")

    verify_evidence_database(evidence_database_path)
    connection = _readonly_connection(Path(evidence_database_path).expanduser())
    connection.close()
    connection = sqlite3.connect(
        Path(evidence_database_path).expanduser().resolve().as_uri() + "?mode=rw", uri=True
    )
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "INSERT OR IGNORE INTO evidence_config_snapshots VALUES (?, ?, ?, ?)",
            (config_id, CONFIG_CANONICALIZATION_VERSION, config_digest, config_json))
        if uses_baseline:
            connection.execute(
                "INSERT OR IGNORE INTO evidence_baseline_snapshots VALUES (?, ?, ?, ?)",
                (baseline_id, BASELINE_CANONICALIZATION_VERSION, baseline_digest, baseline_json))
        connection.execute(
            "INSERT INTO evidence_event_snapshots VALUES (?, ?, ?, ?, ?)",
            (canonical_id, batch["event_digest"], len(events), BATCH_CANONICALIZATION_VERSION, event_json))
        connection.execute(
            """INSERT INTO detection_evidence_sets
            (evidence_set_id, envelope_version, batch_id, batch_digest, config_snapshot_id,
             baseline_snapshot_id, canonical_envelope, evidence_digest, created_at)
            VALUES (?, '2.0', ?, ?, ?, ?, ?, ?, ?)""",
            (digest, canonical_id, batch["event_digest"], config_id, baseline_id,
             serialized, digest, batch["created_at"]))
        connection.commit()
    except sqlite3.IntegrityError:
        connection.rollback()
        raise EvidenceStoreError("Evidence set or batch already exists; no records were replaced") from None
    except sqlite3.Error:
        connection.rollback()
        raise EvidenceStoreError("Evidence set transaction failed and was rolled back") from None
    finally:
        connection.close()
    return {"evidence_set_id": digest, "batch_id": canonical_id,
            "evidence_digest": digest, "evidence_record_count": len(evidence),
            "authenticity_status": "unavailable", "provenance_status": "not_established"}


def verify_persisted_evidence_set(
    evidence_database_path: str | Path,
    evidence_set_id: str,
    batch_database_path: str | Path | None = None,
) -> dict[str, Any]:
    """Read-only verify captured evidence, snapshots, event digest and replay."""
    verify_evidence_database(evidence_database_path)
    if not isinstance(evidence_set_id, str) or len(evidence_set_id) != 64 or any(ch not in "0123456789abcdef" for ch in evidence_set_id):
        raise ValueError("Evidence-set ID is malformed")
    connection = _readonly_connection(Path(evidence_database_path).expanduser())
    try:
        row = connection.execute(
            "SELECT * FROM detection_evidence_sets WHERE evidence_set_id=?", (evidence_set_id,)).fetchone()
        if row is None:
            return {"status": "unverifiable", "reason": "evidence_set_not_found",
                    "authenticity_status": "unavailable", "provenance_status": "not_established"}
        if len(row["canonical_envelope"].encode("utf-8")) > _MAX_ENVELOPE_BYTES:
            return {"status": "unverifiable", "reason": "stored_envelope_exceeds_limit",
                    "authenticity_status": "unavailable"}
        envelope = json.loads(row["canonical_envelope"])
        required = {"contract", "decision", "batch_binding", "event_snapshot",
                    "configuration_binding", "baseline_binding", "evidence_records",
                    "evidence_digest"}
        if (not isinstance(envelope, dict) or set(envelope) != required
                or envelope["contract"] != {
                    "evidence_envelope_version": EVIDENCE_ENVELOPE_VERSION,
                    "evidence_canonicalization_version": EVIDENCE_CANONICALIZATION_VERSION,
                    "domain": "ug-ienabler-ai-shield/detection-evidence-envelope/v2",
                    "detector_version": DETECTOR_VERSION,
                }
                or not isinstance(envelope["decision"], dict)
                or set(envelope["decision"]) != {"decision_set", "evidence_record_count"}
                or envelope["decision"]["decision_set"] != "complete_batch"
                or envelope["decision"]["evidence_record_count"] != len(envelope["evidence_records"])
                or not isinstance(envelope["batch_binding"], dict)
                or set(envelope["batch_binding"]) != {
                    "batch_id", "batch_contract_version", "batch_schema_version",
                    "batch_canonicalization_version", "event_digest"}
                or envelope["batch_binding"]["batch_contract_version"] != BATCH_CONTRACT_VERSION
                or envelope["batch_binding"]["batch_schema_version"] != BATCH_SCHEMA_VERSION
                or envelope["batch_binding"]["batch_canonicalization_version"] != BATCH_CANONICALIZATION_VERSION
                or not isinstance(envelope["evidence_records"], list)
                or len(envelope["evidence_records"]) > _MAX_EVIDENCE_RECORDS
                or not isinstance(envelope["event_snapshot"], dict)
                or set(envelope["event_snapshot"]) != {"event_count", "events"}
                or not isinstance(envelope["event_snapshot"]["events"], list)
                or len(envelope["event_snapshot"]["events"]) > _MAX_EVENTS
                or not isinstance(envelope["configuration_binding"], dict)
                or set(envelope["configuration_binding"]) != {
                    "canonicalization_version", "snapshot_id", "digest", "configuration"}
                or envelope["configuration_binding"]["canonicalization_version"] != CONFIG_CANONICALIZATION_VERSION
                or envelope["baseline_binding"] is None
                or not isinstance(envelope["baseline_binding"], dict)
                or set(envelope["baseline_binding"]) != {
                    "canonicalization_version", "snapshot_id", "digest", "baseline"}
                or envelope["baseline_binding"]["canonicalization_version"] != BASELINE_CANONICALIZATION_VERSION):
            return {"status": "unverifiable", "reason": "unsupported_or_malformed_v2_envelope",
                    "authenticity_status": "unavailable"}
        if _envelope_digest(envelope) != row["evidence_digest"] or row["evidence_digest"] != evidence_set_id:
            return {"status": "invalid", "reason": "evidence_digest_mismatch",
                    "evidence_integrity_status": "mismatch", "authenticity_status": "unavailable"}
        batch = envelope["batch_binding"]
        events = envelope["event_snapshot"]["events"]
        if envelope["event_snapshot"]["event_count"] != len(events):
            return {"status": "invalid", "reason": "event_snapshot_count_mismatch",
                    "event_batch_integrity_status": "mismatch", "authenticity_status": "unavailable"}
        event_row = connection.execute(
            "SELECT * FROM evidence_event_snapshots WHERE batch_id=?", (row["batch_id"],)).fetchone()
        if (event_row is None or event_row["canonical_json"] != _canonical(events).decode("utf-8")
                or event_row["event_count"] != len(events)
                or event_row["batch_digest"] != row["batch_digest"]):
            return {"status": "invalid", "reason": "persisted_event_snapshot_mismatch",
                    "event_batch_integrity_status": "mismatch", "authenticity_status": "unavailable"}
        if (batch["batch_id"] != row["batch_id"] or batch["event_digest"] != row["batch_digest"]
                or calculate_batch_digest(row["batch_id"], events) != row["batch_digest"]):
            return {"status": "invalid", "reason": "event_batch_digest_mismatch",
                    "event_batch_integrity_status": "mismatch", "authenticity_status": "unavailable"}
        config = envelope["configuration_binding"]
        config_row = connection.execute(
            "SELECT * FROM evidence_config_snapshots WHERE snapshot_id=?", (config["snapshot_id"],)).fetchone()
        if (config_row is None or config_row["canonicalization_version"] != CONFIG_CANONICALIZATION_VERSION
                or config_row["canonical_json"] != _canonical(config["configuration"]).decode("utf-8")):
            return {"status": "unverifiable", "reason": "configuration_snapshot_missing_or_changed",
                    "authenticity_status": "unavailable"}
        expected_config = _snapshot(config["configuration"], "ug-ienabler-ai-shield/configuration/v1")
        if expected_config[0] != config["snapshot_id"] or expected_config[1] != config["digest"] or config_row["content_digest"] != config["digest"]:
            return {"status": "invalid", "reason": "configuration_digest_mismatch",
                    "configuration_integrity_status": "mismatch", "authenticity_status": "unavailable"}
        baseline_binding = envelope["baseline_binding"]
        baselines = None
        if baseline_binding is not None:
            baseline_row = connection.execute(
                "SELECT * FROM evidence_baseline_snapshots WHERE snapshot_id=?", (baseline_binding["snapshot_id"],)).fetchone()
            if (baseline_row is None or baseline_row["canonicalization_version"] != BASELINE_CANONICALIZATION_VERSION
                    or baseline_row["canonical_json"] != _canonical(baseline_binding["baseline"]).decode("utf-8")):
                return {"status": "unverifiable", "reason": "baseline_snapshot_missing_or_changed",
                        "authenticity_status": "unavailable"}
            expected_baseline = _snapshot(baseline_binding["baseline"], "ug-ienabler-ai-shield/baseline/v1")
            if expected_baseline[0] != baseline_binding["snapshot_id"] or expected_baseline[1] != baseline_binding["digest"] or baseline_row["content_digest"] != baseline_binding["digest"]:
                return {"status": "invalid", "reason": "baseline_digest_mismatch",
                        "baseline_integrity_status": "mismatch", "authenticity_status": "unavailable"}
            baselines = baseline_binding["baseline"]
        elif any(item.get("rule_id") == "AUTH-003" for item in envelope["evidence_records"]):
            return {"status": "unverifiable", "reason": "required_baseline_missing",
                    "authenticity_status": "unavailable"}
        replay = verify_detection_evidence_batch(
            events, envelope["evidence_records"], config["configuration"], baselines)
        if replay["replay_status"] != "matched":
            return {"status": replay["status"], "replay_status": replay["replay_status"],
                    "evidence_integrity_status": "matched", "authenticity_status": "unavailable",
                    "provenance_status": "not_established", "reason_codes": replay.get("reason_codes", [])}
        external = "not_requested"
        if batch_database_path is not None:
            try:
                verify_batch_database(batch_database_path)
                source = get_detection_batch(batch_database_path, row["batch_id"])
                external = "matched" if (
                    source["event_digest"] == row["batch_digest"]
                    and _canonical(source["events"]) == _canonical(events)
                ) else "mismatch"
            except BatchStoreError:
                external = "unavailable"
        if external == "mismatch":
            return {"status": "invalid", "reason": "external_batch_mismatch",
                    "external_batch_comparison": external, "replay_status": "matched",
                    "authenticity_status": "unavailable", "provenance_status": "not_established"}
        return {
            "status": "replay_matched_internal_consistency_only",
            "replay_status": "matched", "evidence_integrity_status": "matched",
            "event_batch_integrity_status": "matched", "configuration_integrity_status": "matched",
            "baseline_integrity_status": "matched" if baseline_binding is not None else "not_applicable",
            "external_batch_comparison": external, "authenticity_status": "unavailable",
            "authorization_status": "unavailable", "provenance_status": "not_established",
            "evidence_set_id": evidence_set_id, "batch_id": row["batch_id"],
        }
    except (KeyError, TypeError, ValueError, json.JSONDecodeError, RecursionError):
        return {"status": "unverifiable", "reason": "stored_evidence_malformed",
                "authenticity_status": "unavailable", "provenance_status": "not_established"}
    finally:
        connection.close()
