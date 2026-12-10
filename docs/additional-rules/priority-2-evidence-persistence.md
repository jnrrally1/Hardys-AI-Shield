# Priority 2 evidence persistence and reviewer view

Priority 2 contract-v3 evidence is stored in a separate, explicitly selected SQLite
file. It does not add tables to, migrate, open, or change the original schema-v2
database or the existing evidence-v2 store.

## Explicit setup

Use a new path chosen by the operator, for example a new file under a dedicated
temporary test directory. The initializer uses exclusive file creation and refuses
to overwrite any existing file. Do not point it at the existing project database.

```python
from app.priority2_evidence_store import initialize_priority2_evidence_store
initialize_priority2_evidence_store("/explicit/new/path/priority2-evidence.db")
```

Persist only a complete synthetic v3 event batch and its complete alert list. The
store independently replays alerts before writing. Event and evidence digests are
domain-separated SHA-256 integrity checks; they do not establish authenticity,
authorization, trusted provenance, or an external source of truth.

The reviewer view is read-only. It verifies each listed evidence set and reports
internal-integrity/replay status while explicitly leaving authenticity, authorization,
and provenance unavailable. It does not merge Priority 2 findings into the original
six-rule dashboard or alter any existing database schema.

All paths are explicit. Existing files are never initialized, migrated, reset, or
overwritten. Tests use fresh temporary files only.
