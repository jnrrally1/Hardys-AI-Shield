# Priority 1 — Batch 1 and Batch 2 implementation record

**Branch:** `additional-rules/priority-1-core-security`  
**Input contract:** Existing strict simulated event contract (v1)  
**Data:** Fictional synthetic events only.

## Implemented detector logic

### Batch 1 — Authentication
- **AUTH-004:** one finding per successful login with at least three strictly earlier failed logins for the same fictional account in the inclusive 300-second lookback. A failure at the exact success timestamp is excluded.
- **AUTH-005:** one strongest rolling window per simulated source containing successful logins for at least three distinct fictional accounts within 300 seconds.
- **AUTH-006:** one strongest rolling window per fictional account containing successful logins from at least three distinct simulated sources within 600 seconds.

### Batch 2 — Account recovery and lockout
- **ACCOUNT-004:** one finding per successful login preceded by a password-reset request for that account within 1,800 seconds. This is temporal co-occurrence only; the event contract does not prove reset completion or credential use.
- **ACCOUNT-005:** one strongest rolling window containing lock events for at least three distinct fictional accounts within 300 seconds.
- **ACCOUNT-006:** one strongest rolling window containing password-reset requests for one account from at least three distinct simulated sources within 3,600 seconds.

## Validation added

Synthetic tests cover threshold and window boundaries, distinct-entity counting, same-timestamp ordering, malformed batches, and input-order determinism. All detectors call the existing strict parser; no event-contract changes were made.

## Explicit integration limitation

This commit adds isolated detector functions in `app/additional_detections.py`. It does **not** register these alerts in the existing schema-v2 storage/dashboard contract or the six-rule Stage 6.2/6.5 evidence contracts. Those contracts must be extended additively in a subsequent integration task before these alerts can be persisted or represented as independently evidence-verified. The existing six-rule behavior remains untouched.

No live services, external network, real accounts, credentials, tokens, or University of Ghana systems are used.
