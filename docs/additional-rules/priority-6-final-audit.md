# Priority 6 — final audit

## Scope
Branch: additional-rules/priority-6-overlap-alert-control  
Base: integration/additional-security-priorities

Adds a standalone deterministic post-detection overlap aggregator and synthetic
unit tests. Existing contracts, detectors, evidence stores, SQLite schema-v2,
dashboard, and integration facade are not modified.

## Findings and controls
- Contract separation: accepts labelled v1-v4 validated detector outputs. It
  does not combine event batches, normalize events, or call detectors. The
  caller remains responsible for native alert validation.
- Duplicate handling: exact identity includes contract, rule, sorted event
  references, timestamp, and canonical full payload. Distinct payloads are
  not suppressed; duplicate count is retained with the full alert.
- Overlap: only shared event references connect alerts; each edge must be
  within the configured time window. Transitive groups are deterministic.
- Isolation: distinct event IDs remain separate even if account/source labels
  or timestamps happen to match.
- Bounds: validates window, input count, unique alert count, event-reference
  count, identifier shapes, and timezone-aware timestamps.
- Safety: synthetic identifiers only; advisory output; no automated response;
  no live iEnabler access.
- Compatibility: additive application/test/docs files; CI workflow change
  only enables the intended branch and PR validation events.

## Test coverage
Multiple rules on one event, exact repeat suppression with retention,
same-rule repeated observations, transitive overlap, cross-contract grouping,
independent incidents, time-window boundaries, order independence, malformed
contract/envelope/timestamp, invalid windows, duplicate references, empty input.

## Acceptance status
Automated GitHub Actions results will be recorded in the PR after branch CI.
Local Windows rehearsal and performance acceptance remain pending. No production
readiness or real-world detection accuracy is claimed.
