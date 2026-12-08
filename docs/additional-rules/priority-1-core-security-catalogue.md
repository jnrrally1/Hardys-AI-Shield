# Priority 1 — Core Security Additional Rule Catalogue

## Scope and baseline

This branch is based on the preserved main commit `def29341fdcb4a569a70d84a182aacc1d88eed81`. It is isolated from `main` and is intended for authentication, account, session, and privilege detections.

The existing six rules remain authoritative and are not reimplemented here:

- AUTH-001 repeated failed logins
- AUTH-002 failed logins against multiple accounts from one simulated source
- AUTH-003 successful login outside a fictional login baseline
- ACCOUNT-001 repeated MFA failures
- ACCOUNT-002 repeated password-reset requests for one account
- ACCOUNT-003 account lock recorded after earlier authentication failures

All current event inputs are fictional and use the strict six-field contract. Current event types are `login_failed`, `login_success`, `mfa_failed`, `password_reset_requested`, and `account_locked`.

## Rules approved for implementation on this branch

The following rules use only currently accepted event types and fields. Thresholds below are initial deterministic defaults; they must be configurable within strict bounds and persisted in explicit evidence context.

| ID | Name | Initial decision logic | Default window / threshold | Distinction and caveat |
|---|---|---|---|---|
| AUTH-004 | Failure-burst followed by success | For one account, detect a successful login following at least 3 failed logins in the preceding window | 300 seconds; 3 failures | A sequence signal, not proof of compromise; complements AUTH-001 by requiring a subsequent success |
| AUTH-005 | Multi-account successful-login source fan-out | Detect one simulated source successfully logging into at least 3 distinct accounts | 300 seconds; 3 accounts | Complements AUTH-002, which counts failed logins only |
| AUTH-006 | Successful-login source fan-out for one account | Detect one account successfully logging in from at least 3 distinct simulated sources | 600 seconds; 3 sources | Distinct from AUTH-003's per-event baseline deviation; do not claim simultaneous sessions |
| AUTH-007 | Login outcome oscillation | Detect at least 4 outcome transitions in an account's ordered login_success/login_failed sequence | 1800 seconds; 5 events / 4 transitions | Treat as unusual sequence only; exclude MFA events and define same-timestamp tie handling |
| ACCOUNT-004 | Reset-request then login sequence | Detect a successful login after at least 2 reset requests for the same account in the preceding window | 3600 seconds; 2 requests | Co-occurrence only; reset request does not prove reset completion or password change |
| ACCOUNT-005 | Multi-account lockout cluster | Detect at least 3 distinct accounts recorded as locked from one simulated source | 600 seconds; 3 accounts | A cluster indicator; does not establish who initiated the locks |
| ACCOUNT-006 | Multi-account recovery-request fan-out | Detect reset requests for at least 3 distinct accounts from one simulated source | 3600 seconds; 3 accounts | Distinct from ACCOUNT-002, which groups repeated requests by one account |

Rule output must include stable rule ID, rule version, explicit threshold/window, decision timestamp, scope, exact contributing event IDs, measured observations, severity, and a concise non-accusatory explanation. The implementation must define deterministic ordering and inclusive-window semantics.

## Deferred rules requiring a versioned event-contract extension

These are not implementable honestly from the current event vocabulary. They are reserved for a later event-contract version and must not be simulated by inferring fields that do not exist.

| Reserved family | Candidate detections | Required telemetry |
|---|---|---|
| SESSION | Concurrent sessions, session source changes, expired-session reuse, session lifetime anomalies, session termination anomalies, session fixation indicators | Pseudonymous session lifecycle events, session creation/expiry/termination timestamps, authentication state transitions; never real session IDs |
| PRIV | Privilege escalation, unauthorized role change, permission violation, restricted-resource access, admin activity anomaly, excessive privilege assignment | Role/permission change events, actor and target pseudonymous identities, before/after privilege class, authorization decision and resource category |

No credentials, tokens, real session identifiers, IP addresses, student/staff identities, or production records may be introduced. Any future schema extension must use fictional identifiers and type-specific validation.

## Required implementation and acceptance

1. Implement the seven event-compatible rules in a separate module; do not alter the behavior or defaults of the existing six detectors.
2. Add deterministic positive, negative, threshold-minus-one, exact-boundary, just-outside, same-timestamp, reordered-input, duplicate-ID, malformed-event, and cross-rule interaction tests for each rule.
3. Add independent replay verification. Do not silently add rule IDs to Stage 6.2 evidence v1 or the current Stage 6.5 evidence verifier contract. Use a separately versioned additional-rule evidence contract and verifier, or a formally reviewed additive contract version.
4. Ensure schema-v2 storage/dashboard remain unchanged until an explicit compatible storage design is reviewed. New rules must not be silently projected into legacy alert metadata.
5. Include complete evidence for zero-alert and alert-producing batches; reject missing/extra/altered contributors.
6. Add frozen labelled synthetic scenarios and metrics only from those labels. Large unlabelled generated workloads must not be described with precision/recall/F1.
7. Run branch CI and independent review before proposing this branch into the integration branch.

## Safety and interpretation

All tests use fictional simulated events and temporary test resources. No live UG/iEnabler connection, scanning, probing, external service, or real account data is permitted. Alerts indicate patterns requiring review, not proof of malicious activity, account takeover, causation, or authorization failure.


## Implementation status — Priority 1

The first implementation batches are present on this branch:

- Batch 1: AUTH-004, AUTH-005, AUTH-006.
- Batch 2: AUTH-007, ACCOUNT-004, ACCOUNT-005.
- Batch 3: ACCOUNT-006.

Implementation remains isolated in `app/additional_rules/authentication.py`. Tests are in `tests/test_additional_authentication_rules.py`. These functions do not yet integrate with persistent alert storage, dashboard projections, or an independent replay verifier. The isolated evidence contract design is specified in [Priority 1 Evidence Contract v1](priority-1-evidence-contract-v1.md); implementation and tests remain pending. Those are explicit follow-on gates; no rule is considered fully integrated or accepted until its versioned evidence contract, independent replay, and branch CI pass.
