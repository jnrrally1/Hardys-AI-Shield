# Priority 1 — Batches 3 and 4 implementation

**Scope:** SESSION-001–003 and PRIV-001–003  
**Event contract:** strict additive v2 in `app/event_contract_v2.py`  
**Detectors:** `app/priority1_v2_detections.py`  
**Tests:** `tests/test_priority1_v2_detections.py`  
**Safety:** fictional synthetic events only; no live University of Ghana/iEnabler access.

## Implemented detector semantics

| Rule | Trigger | Important limitation |
|---|---|---|
| SESSION-001 | More than the configured number of active sessions for one fictional account. A create opens a session; terminate/expire closes it. Default cap: 3. | Concurrent activity is an indicator, not proof of account compromise. |
| SESSION-002 | Activity strictly later than an expiry event for the same fictional session reference. | Same-timestamp activity is not treated as post-expiry activity. |
| SESSION-003 | At least 6 session-created/terminated lifecycle events for one account in an inclusive 300-second window. | Measures event volume, not user intent or session validity. |
| PRIV-001 | Explicitly denied role-change attempts. | Does not infer that a role change succeeded. |
| PRIV-002 | Allowed access to a restricted resource class after a role-change event, linked by the same fictional account and change reference within 600 seconds. | Temporal correlation only; not proof of causation or policy violation. |
| PRIV-003 | A privileged action whose role/action-code pair is absent from a caller-supplied, version-1 synthetic baseline. | No built-in trusted baseline; missing/malformed/mismatched baseline is rejected. |

## Contract v2 rules

The v1 parser and event contract are unchanged. V2 requires:
- Exact per-event field sets and integer `event_version=2`.
- `simulated=true`, canonical UTC timestamps, allowlisted fictional accounts and sources.
- Bounded synthetic session/change/request references and allowlisted role, resource, and action classifications.
- One creation event per session reference; session references cannot cross fictional accounts; lifecycle events must follow creation; at most one terminal event.
- Unique event IDs and unique role-change request/completion references.
- No cookies, credentials, real session IDs, IP addresses, raw requests, real records, or free-form privileged-action payloads.

## Validation coverage in this batch

The tests cover strict contract/version rejection, extra-field rejection, duplicate IDs, invalid session lifecycle, active-session threshold and closure, strict post-expiry timing, session churn, denied versus allowed role-change attempts, linked role-change/access correlation, baseline enforcement, malformed batches, and deterministic dispatch.

## Remaining acceptance work

These detector tests do not by themselves complete Priority 1. Still required before the priority branch can be marked complete:
1. Run and pass branch CI for all tests.
2. Add stable rule metadata/alert validation for the six v2 IDs.
3. Add independent replay/evidence validation and an additive persistence/reviewer path for v2 without changing schema-v2 or existing evidence-v2 semantics.
4. Add fixed-label positive/negative scenarios for all six rules and cross-rule evaluation.
5. Run adversarial, compatibility, security, and performance measurement audits.
6. Keep Priority 1 separate from main until the user has pulled and tested locally.

All outputs remain advisory indicators. No automated blocking or production-readiness claim is made.
