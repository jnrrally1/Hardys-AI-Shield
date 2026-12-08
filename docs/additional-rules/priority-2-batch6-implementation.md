# Priority 2 — Batch 6 implementation notes

**Rules:** API-006 through API-008  
**Contract:** `web-api-data-event-v1` (event-contract v3)  
**Status:** Implemented on the isolated Priority 2 branch; CI validation pending.

## API-006 — Parameter manipulation anomaly
- One advisory finding per API request whose bounded `parameter_profile` is `unexpected` or `malformed`.
- The `modified` classification is intentionally not sufficient on its own.
- No parameter names or values are accepted or stored.

## API-007 — API response anomaly
- One advisory finding for `server_error`, `unexpected`, or `unexpected_shape` response classifications.
- This is a synthetic response classification, not proof of a server compromise or data exposure.

## API-008 — API account switching
- Group API requests by simulated source and select the strongest inclusive rolling window.
- Alert when at least three distinct fictional `target_username` values occur within 300 seconds.
- Deterministic tie-breaking uses event timestamp and event ID.
- The alert reports a pattern of cross-account targeting; it does not establish whether access succeeded.

## Verification
- The versioned alert contract validates exact API-006/007 categorical metadata and API-008 aggregate metadata.
- The independent replay verifier implements these three semantics separately from the detector module.
- Synthetic tests cover negative/positive cases, inclusive window edge, source separation, invalid thresholds, tampering, malformed batches, and input-order determinism.

## Remaining boundary
The new rules are isolated detector/evidence-verifier functionality. Additive evidence persistence and read-only reviewer integration, expanded evaluation, and broader adversarial/workload validation remain outstanding. No changes to original v1/v2 contracts or databases are made.
