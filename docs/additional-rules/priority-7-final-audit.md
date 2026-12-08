# Priority 7 — final audit

## Scope
Branch: additional-rules/priority-7-dashboard-triage  
Base: integration/additional-security-priorities

Adds an in-memory Streamlit preview for the existing v1-v4 additional-rule
integration facade and a read-only severity triage adapter. No persistence or
evidence-store wiring is added.

## Controls
- Strictly selects one homogeneous contract version per preview run.
- Uses the existing contract-specific integration facade; v2 requires its
  explicit fictional baseline.
- Preserves detector-assigned severity exactly; no synthetic risk scoring,
  automatic promotion, or fabricated critical level.
- Triage output validates registered rule IDs, severity labels, timestamps,
  and event references, then sorts deterministically.
- Preview events and alerts remain in memory and are not written to SQLite.
- Existing schema-v2 database, original six-rule dashboard workflow, evidence
  stores, and default DB path are unchanged.
- Synthetic-only, advisory-only; no live iEnabler access or automated response.

## Validation status
Automated GitHub Actions results must be checked on the final branch head.
Local Windows rehearsal and performance acceptance remain pending. No
production-readiness or real-world detection-accuracy claim is made.
