# Priority 7 — additional-rule dashboard integration and severity triage

## Goal
Expose the separate v1-v4 additional-rule dispatcher in the local Streamlit
dashboard, and provide a read-only triage view of the detector-assigned
severity. This is a preview workflow: entered synthetic events are dispatched
in memory and are not saved to SQLite.

## User workflow
- Select exactly one event contract version (v1, v2, v3, or v4).
- Paste a JSON array containing synthetic events for that one contract.
- For v2 only, supply the required fictional baseline JSON object.
- Run the existing strict integration facade; malformed input is rejected by
  the version-specific normalizer/detector.
- Display a compact alert table with rule, priority, contract, source-defined
  severity, timestamp, related-event count, and review guidance.

## Severity policy
Severity is copied from the existing detector output and sorted for analyst
attention. It is not recalculated, automatically promoted, or presented as a
validated risk score. Current rules do not necessarily emit every severity
level. The triage guidance is advisory and never blocks, modifies, or responds
to an event.

## Compatibility and safety
- The existing schema-v2 dashboard database, stored legacy records, six-rule
  flow, and default database path are untouched.
- Additional-rule preview data is not persisted and does not use the evidence
  stores.
- v1-v4 event contracts remain separate; one homogeneous contract is selected
  per run. v2 still requires an explicit fictional baseline.
- No raw production logs, credentials, tokens, cookies, IP addresses, or
  personal records are requested. The interface is labelled synthetic-only.
- No live University of Ghana/iEnabler service is contacted.
- Alerts are indicators for human review, not proof of an incident; no
  automated blocking or remediation occurs.

## Validation
Unit tests cover stable sorting, preservation of source severity, no mutation,
empty results, and malformed/unsupported alert output. Full CI, local Windows
rehearsal, and performance acceptance are required before integration approval.
