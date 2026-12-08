# Priority 2 — Batch 10 implementation notes

**Rules:** DATA-008, DATA-009, DATA-010  
**Event contract:** additive extension to web-api-data-event-v1 (event-contract v3)  
**Status:** Implemented on the isolated Priority 2 branch; CI validation pending

## DATA-008 — Unusual data access timing
- Uses a dedicated data_access_timing_observed event type with an explicit within_baseline or outside_baseline classification and synthetic baseline reference.
- Flags only allowed synthetic reads/downloads explicitly classified outside the supplied fictional baseline.
- Does not infer a user's real-world schedule or collect local time, timezone, or personal activity.

## DATA-009 — Cross-account data access
- Flags an allowed synthetic read when the record's fictional owner differs from the fictional actor.
- Denied operations and non-read operations are excluded.
- The finding is an ownership mismatch indicator; it does not establish authorization policy or disclosure.

## DATA-010 — Data access followed by export
- Correlates an allowed synthetic read with a later allowed export sharing actor, source, owner, category, and synthetic data-flow reference.
- Default correlation window: inclusive 600 seconds.
- The alert references both events and is not proof of exfiltration or data theft.

## Verification
- The timing event is additive; existing event types and v1/v2 contracts are unchanged.
- Alert validation checks synthetic references, owner/actor identity, explicit decisions, correlation metadata, and event counts.
- Independent evidence replay re-derives all three rules without calling detector functions.
- Synthetic tests cover exact boundaries, mismatch exclusions, malformed references, tampering, missing evidence, and deterministic ordering.

## Remaining boundary
Evidence persistence and reviewer/dashboard integration, fixed-label evaluation, complete cross-priority integration, and broader adversarial/workload validation remain outstanding. Alerts remain advisory.
