# Priority 1 — Event-contract v2 alert and evidence contract

**Versions:** `additional-rules-v2` and `additional-evidence-v2`

The v2 alert envelope is separate from the six original rules and the v1 additional-rule contract. Each rule has an exact alert field set, fixed name/severity, synthetic account validation, canonical timestamp, bounded window, and unique synthetic event references.

The independent v2 replay verifier:
- Uses `normalize_v2_events` and re-implements all six v2 detector semantics without importing the detector module
- Requires a complete exact configuration for all six rules
- Requires a complete version-1 synthetic role/action baseline for PRIV-003
- Compares the complete supplied alert set with replay output, rejecting missing, extra, or modified alerts
- Returns explicit limitations: it proves consistency with supplied synthetic inputs only, not provenance, authorization, or malicious intent

This is an in-memory contract/verifier only. It does not persist findings, connect to the dashboard, authenticate baseline provenance, or modify existing schema-v2/v3/v4 stores.
