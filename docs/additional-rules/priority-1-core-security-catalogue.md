# Priority 1 — Core Security Additional Detection Rule Catalogue

**Status:** Investigation and catalogue baseline  
**Baseline:** `main` at `def29341fdcb4a569a70d84a182aacc1d88eed81`  
**Scope:** New authentication, account-recovery, session, and privilege detections only  
**Safety:** Fictional synthetic events only; offline/local testing; no University of Ghana infrastructure access.

## 1. Compatibility findings

The current event contract is a strict six-field simulated event with five supported event types: `login_failed`, `login_success`, `mfa_failed`, `password_reset_requested`, and `account_locked`. The current six rules remain AUTH-001–003 and ACCOUNT-001–003.

The current parser, storage metadata validation, dashboard verification, Stage 6.2 evidence-v1 adapter, Stage 6.5 verifier, evidence-v2 store, Stage 7 evaluation catalogue, and performance labels contain six-rule assumptions. Additional rules must not be represented as verified until each layer is deliberately extended. Existing evidence contracts and schema-v2 behavior must remain backward compatible.

## 2. Candidate rules and implementation batches

The following are the initial Priority 1 candidates. Rule semantics are deliberately distinct from the existing six. Thresholds below are proposed starting values for synthetic evaluation, not claims about real-world attack prevalence. Each threshold must be configurable, bounded, documented, and independently revalidated by downstream consumers.

### Batch 1 — Authentication sequences (existing event types)

| Rule ID | Name | Proposed logic | Initial synthetic parameters | Important distinction |
|---|---|---|---|---|
| AUTH-004 | Failed-login burst followed by success | For one fictional account, detect a successful login preceded by at least 3 failed logins in the prior 300 seconds. | 3 failures / 300s; medium | Sequence ends at a success; distinct from AUTH-001, which alerts on the failure burst itself. Does not prove compromise. |
| AUTH-005 | Multi-account successful-login fan-out | Detect one simulated source successfully authenticating to at least 3 distinct fictional accounts within 300 seconds. | 3 accounts / 300s; medium | Uses successful logins, unlike AUTH-002's failed-login fan-out. |
| AUTH-006 | Single-account source fan-out | Detect one fictional account successfully authenticating from at least 3 distinct simulated sources within 600 seconds. | 3 sources / 600s; medium | Counts source diversity across a bounded sequence; AUTH-003 remains a per-login comparison against the explicit baseline. |

### Batch 2 — Account recovery and lockout patterns (existing event types)

| Rule ID | Name | Proposed logic | Initial synthetic parameters | Important distinction |
|---|---|---|---|---|
| ACCOUNT-004 | Recovery-to-login sequence | Detect a successful login for an account within 30 minutes after a password-reset request. | 1 request → success / 1800s; low | Reports temporal co-occurrence only. The event contract does not prove reset completion or that the login used a reset credential. |
| ACCOUNT-005 | Multi-account lockout wave | Detect at least 3 distinct fictional accounts becoming locked within 300 seconds. | 3 accounts / 300s; medium | Detects a lockout wave; ACCOUNT-003 is per-account and relates prior failures to a lock event. |
| ACCOUNT-006 | Cross-source recovery fan-out | Detect password-reset requests for one account from at least 3 distinct simulated sources within 3600 seconds. | 3 sources / 3600s; low | Distinct source fan-out, not the repeated-request count already detected by ACCOUNT-002. |

### Batch 3 — Session lifecycle (requires event-contract v2)

| Rule ID | Name | Required synthetic events | Proposed logic |
|---|---|---|---|
| SESSION-001 | Concurrent session anomaly | `session_created`, `session_terminated` with synthetic session reference | Detect more than a configured number of simultaneously active sessions for one fictional account. |
| SESSION-002 | Expired-session activity | `session_created`, `session_expired`, `session_activity` | Detect activity strictly after the recorded expiry for the same synthetic session reference. |
| SESSION-003 | Session churn anomaly | `session_created`, `session_terminated` | Detect unusually high session creation/termination frequency for one account within a bounded window. |

### Batch 4 — Privilege and authorization (requires event-contract v2)

| Rule ID | Name | Required synthetic events | Proposed logic |
|---|---|---|---|
| PRIV-001 | Unauthorized role-change attempt | `role_change_attempted`, `authorization_decision` | Detect a denied role/permission change attempt; do not infer successful privilege escalation. |
| PRIV-002 | Privilege-change followed by restricted access | `role_changed`, `resource_accessed`, authorization context | Detect a configured sensitive resource access following a privilege change within a bounded interval; report sequence, not causation. |
| PRIV-003 | Privileged-account activity anomaly | `privileged_action`, account role context and versioned baseline | Detect privileged actions outside a supplied, validated synthetic role/action baseline. |

## 3. Event-contract v2 requirements

Before Batch 3 or Batch 4 implementation, design a separately versioned event envelope. Do not add optional unvalidated fields to the current six-field contract. New event types must use strict per-type schemas and bounded synthetic identifiers. Session references must be fictional, non-secret test identifiers; no real session IDs, cookies, tokens, credentials, IP addresses, or personal records may be used.

The event-contract extension must define timestamp semantics, account/session/actor/resource relationships, authorization outcomes, duplicate handling, ordering, size limits, and compatibility behavior. Existing v1 parsing remains unchanged.

## 4. Cross-layer implementation requirements

For every implemented rule:
1. Define a stable rule ID, rule version, bounded configuration, time-window semantics, severity, and explicit explanation codes.
2. Add positive, negative, threshold-boundary, timestamp-tie, reordered-input, malformed-batch, and cross-rule interaction tests.
3. Independently validate alert metadata and event relationships in storage/dashboard paths.
4. Extend evidence capture and independent replay through an additive evidence contract/version. Do not silently change Stage 6.2 evidence v1 or existing evidence-v2 semantics.
5. Extend evidence-store validation, evaluation scenarios, ground-truth labels, and performance tooling.
6. Preserve all six existing rules and schema-v2/v3/v4 isolation behavior.
7. Treat detections as suspicious indicators, not proof of compromise or causation.

## 5. Exclusions and deferred candidates

- No credential stuffing claim based solely on AUTH-001; use neutral descriptions.
- No account takeover conclusion from AUTH-004 or AUTH-006.
- No claim that a password reset succeeded from ACCOUNT-004.
- No rule can detect password changes, account creation, MFA enrollment changes, API activity, web exploits, data exports, or configuration changes until corresponding strictly validated synthetic event types are designed.
- No live network scans, web requests, production telemetry, or testing against University of Ghana/iEnabler systems.

## 6. Acceptance gates

A batch is complete only when its rule semantics, event requirements, tests, storage/dashboard validation, evidence replay, evaluation labels, and documentation are implemented and independently reviewed. Each priority branch must pass CI before integration. Integration must occur through a separate branch and a final full regression audit. Do not merge to `main` until the user has had the opportunity to pull and test locally.

## 7. Next execution sequence

1. Review and freeze this catalogue.
2. Implement Batches 1 and 2 against the existing event contract.
3. Design and validate event-contract v2 before Batches 3 and 4.
4. Implement Batches 3 and 4.
5. Run branch-level audits and CI.
6. Integrate Priority 1 with Priority 2 and Priority 3 only after each is independently validated.
7. Run the complete compatibility, evidence, evaluation, and security audit before proposing a merge.
