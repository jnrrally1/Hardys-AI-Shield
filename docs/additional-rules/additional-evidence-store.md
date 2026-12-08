# Additional-rule evidence store and reviewer adapter

- The new store is separate from the original schema-v2/v3/v4 database and uses its own `additional-evidence-store-v1` schema.
- A caller must supply an explicit file path. The legacy default database path is rejected. Parent directories must already exist.
- New database files are created exclusively; an existing file or symbolic link is never overwritten.
- Events, configuration, baseline and alerts are independently replay-verified before any database file is created.
- The read API opens SQLite in read-only/query-only mode, checks database integrity and schema version, and replays the stored evidence again before returning alerts.
- The dashboard adapter is read-only and exposes only replay-verified alerts.
- The store is not tamper-proof and does not authenticate event origin, configuration provenance, or baseline provenance. It is a local synthetic-evidence store, not a production audit ledger.
