# Priority 3 evidence persistence and reviewer adapter

Priority 3 v4 evidence is stored in a standalone SQLite database with a new,
explicit caller-selected path. Initialization uses exclusive file creation and
refuses an existing file. It does not open, migrate, reset, or overwrite the
legacy schema-v2 database or any earlier evidence store.

Before persistence, v4 events and exact alert metadata are validated and alerts
are compared with a fresh deterministic replay. Reads are read-only and check
the SQLite schema, canonical JSON, counts, event digest, evidence digest and
evidence-set identity. The reviewer adapter is read-only.

**Important verification limit:** replay uses the same Priority 3 detector
implementation; it is not an independent implementation. SHA-256 detects
changes relative to stored values but does not establish authenticity,
authorization, trusted provenance, or an external source of truth. Findings
remain advisory synthetic indicators.

Tests create databases only inside temporary directories. No ignored local
database is assumed absent, and no local user database is opened or changed.
