# Priority 8 — evidence architecture review and careful consolidation

## Findings

The evidence layer currently has three distinct designs:

1. Priority 1 v1/v2: a combined additional-evidence store with one table and
   contract-version discriminator. It verifies v1/v2 with their separate
   verifiers, stores configuration and optional baseline, and uses an
   exclusive-create path policy that requires an existing parent directory.
2. Priority 2 v3: a dedicated evidence-set schema with event/evidence digests,
   explicit store initialization, bounded document sizes, read-only listing,
   and replay verification.
3. Priority 3 v4: a dedicated evidence-set schema very similar to Priority 2,
   with its own v4 verifier and evidence-set identifiers.

The v3 and v4 stores duplicated byte-for-byte low-level canonical JSON and
domain-separated SHA-256 serialization behavior. The Priority 1 store has
different serialization and persistence semantics, so it must not be silently
converted to the v3/v4 digest format.

## Consolidation implemented

Added `app/evidence_store_common.py` with two narrowly scoped pure helpers:
- deterministic canonical JSON with configurable `ensure_ascii` and
  `allow_nan=False`;
- domain-separated SHA-256 using the existing v3/v4 separator and UTF-8
  encoding.

Priority 2 and Priority 3 now delegate their existing private serialization
helpers to this common implementation. Their current domains, canonical JSON
settings, schema definitions, record identifiers, persistence transactions,
and public APIs remain unchanged. Regression tests compare the shared output
to the pre-existing serialization/digest formula.

## Deliberately not consolidated

- SQLite schemas and table names remain version-specific.
- Path policies and exclusive-create behavior remain owned by each store.
- v1/v2 evidence payloads, configuration, baseline, and verification flow
  remain separate from v3/v4.
- Replay verifiers remain independent per contract family; this helper does
  not merge or rewrite event schemas.
- Reviewer adapters and their status vocabulary remain versioned.
- No migration, shared database, schema rewrite, evidence copy, or default-path
  change is introduced.

## Evidence limitations

Replay verifies consistency against the implemented verifier, not authenticity
or trusted origin. SHA-256 detects changes relative to the digest inputs; it
does not prove authorization, provenance, trusted baseline, or source identity.
Priority 3 replay uses the same detector implementation. All evidence remains
synthetic and advisory.

## Validation gates

Run the complete repository suite and compilation on the final branch head.
Local Windows rehearsal and performance acceptance remain pending. No
production-readiness claim is made.
