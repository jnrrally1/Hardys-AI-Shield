# Priority 3 — Advanced Monitoring Additional Rule Catalogue

## Scope

This isolated branch covers infrastructure/system, availability/abuse, and audit-integrity detections. These candidates require explicit synthetic telemetry not present in the current authentication-only event contract. They must not be inferred from unrelated login events.

## System and infrastructure rules

| ID | Rule | Required synthetic event facts |
|---|---|---|
| SYS-001 | Configuration change anomaly | Configuration category, change actor pseudonym, approved change reference |
| SYS-002 | Security-control modification | Control category, before/after state, change outcome |
| SYS-003 | Audit logging interruption | Collector heartbeat/state events and expected interval |
| SYS-004 | Repeated service failures | Service category, normalized failure class, timestamps |
| SYS-005 | Unexpected administrative operation | Operation category, actor privilege class, policy result |
| SYS-006 | Database connection anomaly | Database service category, client class, connection outcome/rate |
| SYS-007 | Database permission anomaly | Permission class, actor/target pseudonyms, authorization result |
| SYS-008 | Security component failure | Component category, health state and bounded heartbeat sequence |

## Availability and automated-abuse rules

| ID | Rule | Required synthetic event facts |
|---|---|---|
| AVAIL-001 | Request-flood indicator | Request counts by pseudonymous source and bounded time window |
| AVAIL-002 | Distributed request-flood indicator | Aggregated counts across pseudonymous sources and route categories |
| AVAIL-003 | Expensive-operation concentration | Operation class, bounded cost/resource bucket, count and window |
| AVAIL-004 | Resource exhaustion indicator | CPU/memory/connection utilization buckets and sampling timestamps |
| AVAIL-005 | Automated account-creation pattern | Account-creation events, pseudonymous source, outcome |
| AVAIL-006 | Automated form-submission pattern | Form category, submission outcome and rate |
| AVAIL-007 | CAPTCHA failure anomaly | Challenge outcome category and bounded rate |
| AVAIL-008 | Service discovery/probing pattern | Service/route category sequence and response class |

## Integrity and audit-monitoring rules

| ID | Rule | Required synthetic event facts |
|---|---|---|
| INTEGRITY-001 | Audit event alteration indicator | Independently anchored expected digest and observed digest |
| INTEGRITY-002 | Audit event deletion/gap indicator | Sequence checkpoints or independently supplied expected event count |
| INTEGRITY-003 | Event sequence inconsistency | Explicit sequence number/source clock policy and bounded event references |
| INTEGRITY-004 | Evidence digest mismatch | Evidence object, canonicalization version and independently obtained expected digest |
| INTEGRITY-005 | Detection configuration change | Versioned configuration identity and independently approved expected digest |
| INTEGRITY-006 | Baseline modification anomaly | Versioned baseline identity and independently anchored expected digest |
| INTEGRITY-007 | Evidence replay disagreement | Versioned replay result and exact captured evidence context |
| INTEGRITY-008 | Duplicate event submission | Stable event identity and idempotency/deduplication context |

Some integrity capabilities overlap with existing Stage 6.4 and 6.5 mechanisms. These rules should only be added where they provide a distinct detector decision or monitoring workflow. Do not duplicate existing evidence-verification APIs under new IDs.

## Contract and trust requirements

- Use a versioned synthetic telemetry contract with strict typed enumerations and bounded numeric fields.
- Use temporary databases for tests; never inspect or mutate the user's existing local databases.
- Integrity rules must distinguish local consistency from independently anchored integrity.
- A digest computed and stored in the same writable database is not an independent trust anchor.
- No signatures, trusted keys, approvals, provenance, or authorization claims may be fabricated.
- Audit gaps require an explicit expectation source; absence of an event alone does not prove deletion.
- Resource exhaustion indicators require a defined sampling interval and measurement semantics.

## Acceptance

Each implemented rule needs deterministic labelled positive/negative/boundary scenarios, malformed/adversarial tests, complete replay evidence, resource limits, and branch CI. Cross-priority integration must test event-contract compatibility, evidence isolation, duplicate IDs, ordering, and failure classification.

## Safety

Synthetic/offline only. No live infrastructure monitoring, scanning, probing, service requests, or production telemetry. Findings are indicators requiring human review, not proof of compromise or tampering.
