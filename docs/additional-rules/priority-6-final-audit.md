# Priority 6 — final audit

## Scope and implementation

Priority 6 is a deterministic, bounded post-detection layer implemented in
`app/alert_overlap_control.py`. It consumes already-validated synthetic alert
envelopes labelled with their original v1-v4 contract version. It does not run
detectors, combine event batches, or alter event, detector, evidence, database,
or dashboard contracts.

## Verified controls

- Exact duplicate observations are identified by contract version, rule ID,
  sorted event references, timestamp, and canonical full alert payload.
  Different payload details are not suppressed. Original alert payloads and
  duplicate counts remain available in advisory incident output.
- Overlap requires a shared synthetic event reference and a timestamp link
  within the configured 1–3,600 second window (default 300 seconds).
- Complete transitive incident components are bounded by their total
  first-to-last timestamp span; pairwise-valid chains cannot create an
  overlong incident.
- A synthetic event ID reused across different contract versions is rejected.
  This is deliberate contract isolation; cross-contract grouping by a reused
  ID is not supported.
- Grouping is deterministic and input-order independent. For each event ID,
  connecting consecutive timestamp-sorted observations is sufficient to
  preserve the connected components of the full pairwise overlap graph.
- The grouping pass uses adjacent links rather than repeating all pairwise
  comparisons for every shared event reference. A maximum-fanout regression
  test exercises 1,000 unique alerts with 500 shared references each.
- Input, unique-alert, event-reference, timestamp, contract, rule-ID, and
  correlation-window limits are validated.
- Output remains `advisory_review`; there is no blocking, locking, remediation,
  evidence deletion, or live-system action.

## Test coverage

Synthetic tests cover multi-rule same-event overlap, exact duplicate counting
with payload retention, distinct event isolation, transitive overlap, total
span rejection and exact-boundary acceptance, cross-contract ID collision
rejection, outside-window separation, deterministic ordering, payload-sensitive
deduplication, malformed inputs, and maximum-fanout stress.

## Compatibility and safety

No event contract, detector logic, evidence digest, SQLite schema, dashboard
contract, or ruleset is changed. Tests use synthetic fixtures only. No live
University of Ghana/iEnabler infrastructure or telemetry is accessed.

## Acceptance status

The implementation and corrective audit are additive. Final acceptance still
requires the latest branch CI run and a local Windows full-suite rehearsal.
Performance claims are limited to the bounded algorithm and stress fixture;
no production traffic or real-world detection-accuracy claim is made.
