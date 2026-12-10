# Priority 8 — final evidence architecture audit

## Scope
Branch: additional-rules/priority-8-evidence-architecture  
Base: integration/additional-security-priorities

## Architecture decision
A narrow shared serialization helper is appropriate for the duplicated v3/v4
canonical JSON and domain-separated SHA-256 code. Broader storage consolidation
is not justified yet because the v1/v2 and v3/v4 stores have materially
different schemas, path policies, payloads, and verifier contracts.

## Changes
- Added app/evidence_store_common.py for canonical JSON and domain-separated
  SHA-256.
- Priority 2 and Priority 3 delegate their existing private helpers to the
  shared implementation.
- Added regression tests proving the output matches the former formula.
- Kept schemas, digest domains, digest identifiers, SQLite transactions,
  verifier APIs, path policies, and reviewer adapters unchanged.

## Safety and compatibility
No database is opened or migrated by the new helper. No existing data is
rewritten. The original schema-v2 database/default path remains untouched.
No shared evidence database or automated trust assertion is introduced.
Only synthetic evidence is in scope; no live iEnabler systems are accessed.

## Validation
GitHub Actions run #48164047817 passed on commit
`6a4b3e497d3cbbaf4e751c3ebd9e76e8a180ea6f` (dependency installation,
compile step, and complete test suite). Local Windows rehearsal and performance
acceptance remain pending. This work does not establish authenticity,
authorization, provenance, or production readiness.
