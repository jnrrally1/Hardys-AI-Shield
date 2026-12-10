# Priority 2 — Batch 9 implementation notes

**Rules:** DATA-005, DATA-006, DATA-007  
**Event contract:** `web-api-data-event-v1` (event-contract v3)  
**Status:** Implemented on the isolated Priority 2 branch; CI validation pending.

## DATA-005 — Repeated export activity
- Counts explicitly allowed synthetic export events per fictional account and simulated source.
- Default threshold: 3 exports in an inclusive 600-second window.
- Denied exports are excluded. The alert retains only bounded metadata and synthetic references.

## DATA-006 — Unauthorized data modification attempt
- Flags a synthetic `update` operation only when authorization is explicitly recorded as denied.
- This is an attempted/denied modification indicator, not evidence that data changed.
- The v3 event contract does not contain a role-permission matrix for successful updates; the detector therefore does not claim to identify successful unauthorized modifications.

## DATA-007 — Data deletion anomaly
- Counts explicitly allowed synthetic `delete` operations per fictional account, source, and category.
- Default threshold: 5 deletions in an inclusive 300-second window.
- Denied operations and other operation types are excluded.

## Verification
- Added strict alert-contract metadata checks and independent replay that does not import detector functions.
- Synthetic tests cover thresholds, inclusive boundaries, authorization outcomes, source/category separation, tampering, malformed input, and deterministic ordering.
- No production data, real records, payloads, or live systems are involved.

## Remaining
DATA-008–DATA-010, additive evidence persistence and reviewer/dashboard integration, fixed-label evaluation, adversarial/workload validation, and final compatibility/security audit remain outstanding.
