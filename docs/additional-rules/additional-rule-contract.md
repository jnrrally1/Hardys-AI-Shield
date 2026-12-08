# Priority 1 additional-rule contract — implementation note

**Contract:** `additional-rules-v1`  
**Branch:** `additional-rules/priority-1-core-security`

This module establishes a registry for AUTH-004–006 and ACCOUNT-004–006 without modifying the original six-rule registry or any existing SQLite/evidence schema.

## Contract responsibilities

- Stable rule ID and rule name.
- Expected input event types.
- Severity fixed by the registry rather than caller-supplied prose.
- Explicit explanation code for later evidence envelopes.
- Exact configuration keys, defaults, integer-only types (booleans rejected), and bounded ranges.
- A common alert-envelope validator for downstream storage and dashboard adapters.

## Compatibility boundary

The registry is intentionally separate from `app/rule_contract.py`, `app/storage.py`, `app/evidence_verifier.py`, and `app/evidence_store.py`. Those modules enforce the original six-rule contracts and existing schema versions. They are not widened or silently reinterpreted by this change.

## Next additive integration stage

1. Build an independent additional-rule evidence verifier that replays each rule without calling the production detector functions.
2. Build an explicit-path, separately versioned additional-rule evidence store; no default DB path and no automatic migration.
3. Add a read-only dashboard adapter that displays only findings that pass the independent verifier.
4. Add positive/negative ground-truth scenarios and evaluation labels for all six additional rules.
5. Test compatibility against all existing six-rule and schema-v2/v3/v4 tests.

The registry is not itself proof that a finding is valid. Downstream layers must independently validate configuration, contributing events, relationships, and replay results. SHA-256 digests, if used, establish consistency only against an independently obtained expected digest, not authenticated provenance.
