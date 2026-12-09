# Priority 5 — cross-contract correlation design

**Branch:** `additional-rules/priority-5-cross-contract-correlation`  
**Base:** `integration/additional-security-priorities`  
**Status:** initial synthetic correlation rule and validation tests implemented.

## Objective

Detect a multi-stage synthetic sequence across the existing v1, v2, and v3
event families without merging or changing their strict event contracts or
the version-specific rule dispatchers.

## Correlation rule CORR-001

The engine emits one advisory incident when all stages align for the same
fictional actor and simulated source:

1. At least three failed v1 logins occur within the configured authentication
   failure window.
2. A later successful v1 login occurs for that same actor/source.
3. A later v2 completed role change is initiated by that actor.
4. A later allowed v3 sensitive/restricted data access or export is performed
   by that actor and concerns the role-change target account.

The default total correlation window is 900 seconds and the default
authentication-failure window is 600 seconds. Both are bounded integer
parameters. The role-change and data operation are ordered after the prior
stage; denied data operations do not satisfy the final stage.

## Contract isolation and validation

- Input is a mapping of separate `v1`, `v2`, `v3`, and optional `v4`
  batches. Each family is normalized only by its existing strict validator.
- Mixed contract batches are never passed to existing detectors or rewritten
  into a shared event schema.
- Event IDs must be unique across all supplied contract batches.
- Existing event contracts, rule detectors, evidence stores, and dashboard
  modules are not modified.

## Correlation rule CORR-002

The engine also emits an advisory incident for an account-recovery-to-API
inconsistency sequence:

1. At least two v1 password-reset requests occur for one fictional account and
   simulated source within the configured authentication window.
2. A later v2 session-creation event occurs for that same account/source.
3. A later v3 API request for that account/source is classified as having
   missing or invalid authentication while authorization is allowed and the
   response is successful.

This is an inconsistency indicator, not proof of account takeover or successful
unauthorized access. The incident records the API target account separately.

## Infrastructure context

v4 has no user identity. Same-source and nearby-time infrastructure/monitoring
observations may be attached as `environment_context_event_ids`, but they are
not contributing stages and never attribute infrastructure behavior to a
fictional account.

## Incident output and deduplication

Each incident includes a deterministic synthetic incident ID, correlation rule
ID, actor/target references, source, ordered contributing event IDs, optional
environment-context event IDs, and a plain-language advisory interpretation.
Repeated discovery of the same chain is deduplicated by its stable incident ID.
The ID is a deterministic grouping key, not a cryptographic proof, signature,
or provenance claim.

## Limitations

- The current implementation contains one explicit correlation pattern; it
  does not claim comprehensive attack-chain coverage.
- It correlates only synthetic, contract-valid event records.
- Time/source/account alignment is a heuristic and does not prove causation,
  compromise, or data exfiltration.
- No real University of Ghana/iEnabler data or systems are accessed.
- No automated blocking, account changes, or remediation is performed.
- Additional patterns, multi-rule overlap tests, severity/triage, and dashboard
  wiring remain future work.

## Validation

Tests cover positive v1-v2-v3 sequences for both correlation patterns, negative
cases, multiple incident types in one batch, v4 contextual evidence, contract
validation, cross-contract duplicate IDs, invalid time windows, and
deterministic output.


## Corrective incident grouping

The corrective integration branch groups multiple successful logins that
complete the same selected failed-login episode and lead to the same role
change/data operation into one CORR-001 incident. It also groups multiple
qualifying sessions following the same selected password-reset episode and
preceding the same API-authentication inconsistency into one CORR-002 incident.
All qualifying success/session event IDs remain in the incident evidence.
Distinct initiating failure/reset sets, role changes, data operations, or API
requests remain separately identifiable. Incident IDs are stable grouping keys,
not proof of provenance or malicious intent.
