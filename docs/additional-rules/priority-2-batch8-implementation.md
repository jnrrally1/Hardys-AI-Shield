# Priority 2 — Batch 8 implementation notes

**Rules:** DATA-002 through DATA-004  
**Event contract:** `web-api-data-event-v1` (event-contract v3)  
**Status:** Implemented on the isolated Priority 2 branch; CI validation pending.

## DATA-002 — Bulk data extraction indicator
- Aggregates allowed synthetic `read` and `download` record counts across categories for one fictional account/source pair.
- Default threshold: 5,000 records in an inclusive 600-second window.
- This is a volume indicator only; it does not establish export, disclosure, or exfiltration.

## DATA-003 — Sensitive data access indicator
- Flags allowed access to the synthetic `finance` or `identity` categories when sensitivity is classified as `sensitive` or `restricted`.
- Denied access and other categories do not trigger this rule.
- The finding is a review signal, not a policy violation or proof of misuse.

## DATA-004 — Unusual download activity
- Counts allowed `download` operations by fictional account, source, and record category.
- Default threshold: 5 downloads in an inclusive 300-second window.
- This measures download frequency; DATA-002 separately measures aggregate record volume.

## Verification
- The alert contract now distinguishes data-operation references from web/API request references and validates rule-specific aggregate or categorical metadata.
- Independent replay implements each rule without importing production detector functions.
- Tests cover exact volume/frequency thresholds, inclusive windows, category/source separation, denied-operation exclusions, tampering, malformed batches, and deterministic results.

## Remaining boundary
DATA-005–DATA-010, additive evidence persistence and reviewer integration, fixed-label evaluation, and broader adversarial/workload validation remain outstanding. Existing v1/v2 contracts and stores remain unchanged.
