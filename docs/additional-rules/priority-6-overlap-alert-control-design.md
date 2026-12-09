# Priority 6 — overlap testing and alert-flood control

## Goal

Add a deterministic, bounded post-detection layer that groups overlapping
synthetic alerts and counts exact duplicate observations without changing any
existing event, detector, evidence, database, or dashboard contract.

## Data flow

1. Each v1, v2, v3, or v4 event batch is normalized and dispatched only through
   its own existing strict detector path.
2. The caller supplies each already-validated detector alert in an envelope
   with its original contract version and alert payload.
3. The aggregator validates the common fields it relies on, retains a deep copy
   of the complete original alert, and never mutates or reinterprets it.
4. Exact repeats are keyed by contract, rule ID, sorted event references,
   timestamp, and canonical full alert payload. Different payload details are
   not suppressed. The original alert is retained with a duplicate count.
5. Distinct alerts connect only when they share a synthetic event reference
   and timestamps are within the configured bounded window. Connected
   components are emitted as advisory incidents.

The module does not run detectors or validate family-specific alert schemas.
The caller must pass outputs from the appropriate existing validated
dispatcher. Event contracts are not combined or coerced.

## Bounds and deterministic behavior

- Correlation window: integer 1–3,600 seconds; default 300.
- Maximum input observations: 10,000.
- Maximum unique alert records: 1,000.
- Maximum event references per alert: 500.
- Event references must be synthetic SIM-prefixed identifiers.
- Timestamp must be ISO-8601 with timezone.
- Input ordering does not affect output.
- Each complete transitive incident component must remain within the
  configured first-to-last timestamp span.
- For each event ID, candidate alert pairs are enumerated in deterministic
  timestamp order and processed once globally, even when alerts share several
  event IDs. Bit masks avoid regenerating dense pair sets for every reference.
- A rejected component merge cannot become valid later because component spans
  only stay the same or grow; therefore a previously attempted pair is safe to
  skip on subsequent shared references.
- A synthetic event ID may belong to only one contract version. Reuse across
  contract versions is rejected rather than grouped.
- Similar account/source labels or nearby timestamps do not merge incidents.

## Safety and evidence semantics

All output is advisory_review. No blocking or remediation is performed.
Deduplication reduces repeated alert presentation, not evidence retention:
original alert payloads and duplicate counts remain in the incident. The
deterministic incident key is not a signature, trusted identity, provenance
proof, or authenticity claim. Only synthetic fixtures are used; no live
University of Ghana/iEnabler infrastructure or telemetry is accessed.

## Validation and limitations

Tests cover same-event multi-rule overlap, same-contract overlap, exact
duplicates, repeated same-rule alerts, independent event references,
transitive grouping, bounded windows, order independence, cross-contract ID
collision rejection, malformed/oversized inputs, and maximum-fanout behavior.
This is not a dashboard integration and does not yet consume Priority 5
correlation incidents. Local Windows rehearsal and CI for the latest branch
remain acceptance requirements. Synthetic tests do not estimate real-world
detection accuracy.
