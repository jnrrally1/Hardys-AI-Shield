# Priority 2 — Batch 7 implementation notes

**Rules:** API-009, API-010, DATA-001  
**Event contract:** `web-api-data-event-v1` (event-contract v3)  
**Status:** Implemented on the isolated Priority 2 branch; CI validation pending.

## API-009 — API rate-limit violations
- Counts explicit `rate_limit_decision=limited` outcomes per fictional account/source pair.
- Default threshold: 5 limited outcomes in an inclusive 300-second rolling window.
- Does not infer malicious intent from rate limiting.

## API-010 — API authentication-bypass indicator
- Flags a request only when authentication is classified as `missing` or `invalid` while authorization is recorded as `allowed`.
- This is an event-consistency indicator, not proof of a successful bypass.

## DATA-001 — Excessive record access
- Aggregates only allowed synthetic `read` operations by fictional account, simulated source, and record category.
- Default threshold: 1,000 synthetic records in an inclusive 300-second rolling window.
- Only bounded integer record counts are stored; no record contents are accepted.
- Denied operations, non-read operations, and different record categories are not combined.

## Verification
- The alert contract validates API-009 aggregate metadata, API-010 decision combinations, and DATA-001 operation references and record-count totals.
- Independent replay reproduces all three rules without importing production detector code.
- Tests cover exact thresholds, inclusive time boundaries, account/source/category separation, denied/non-read exclusions, tampering, malformed batches, and deterministic ordering.

## Remaining boundary
Evidence persistence and reviewer integration, fixed-label Priority 2 evaluation, remaining API/DATA batches, and broader adversarial/workload validation remain outstanding. Existing v1/v2 contracts and stores remain unchanged.
