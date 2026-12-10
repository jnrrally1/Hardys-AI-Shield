# Priority 5 — cross-contract correlation final audit

**Branch:** `additional-rules/priority-5-cross-contract-correlation`  
**Base:** `integration/additional-security-priorities`  
**Scope:** v1-v4 contract isolation, CORR-001 sequence correlation, v4 contextual enrichment, deterministic incident output, and tests.

## Implemented

- `app/cross_contract_correlation.py` accepts separate v1, v2, v3, and v4 event batches and validates each with its existing contract normalizer.
- It rejects unsupported contract keys, malformed contract batches, empty overall input, invalid time windows, and duplicate event IDs across contract families.
- CORR-001 detects at least three failed v1 logins, a subsequent successful login, a subsequent completed v2 role change initiated by the same actor, and a later allowed v3 sensitive/restricted data access or export for the role-change target.
- CORR-002 detects at least two v1 password-reset requests, a subsequent v2 session creation for the same account/source, and a later v3 API request where authentication is missing/invalid but authorization is allowed and the response is successful.
- v4 infrastructure/monitoring observations can be attached as same-source/time context. Since v4 has no user identity, they are not contributing chain stages and are not attributed to the actor.
- Incident records contain deterministic synthetic IDs, rule and incident type, actor/target, source, time bounds, contributing contract and event IDs, contextual event IDs, stage summary, and an advisory interpretation.
- Repeated identical chains are deduplicated by deterministic incident ID.

## Tests and CI

Tests cover:
- Positive v1-v2-v3 authentication-to-privilege-to-data and account-recovery-to-API-auth-inconsistency sequences.
- Multiple distinct correlation incidents emitted from one combined batch.
- v4 context attachment without actor attribution.
- Negative cases for insufficient login failures, denied exports/API authorization, insufficient password-reset requests, and mismatched actor/source/target.
- Invalid contract batches, unsupported contract families, cross-contract duplicate event IDs, invalid time-window values, deterministic output, and empty input.

GitHub Actions run **48155243657** completed successfully:
- Dependency installation: success.
- Application and test compilation: success.
- Complete test suite: success.

## Compatibility and safety

- Existing v1-v4 event contracts and their normalizers are unchanged.
- Existing rule detectors, evidence stores, schema-v2 database, dashboards, and integration facade are unchanged.
- Synthetic event fixtures only. No live University of Ghana/iEnabler system or logs were accessed.
- No automated blocking, account changes, or remediation is implemented.
- No main or integration branch was modified by this Priority 5 branch.

## Limitations

- Two initial correlation patterns (CORR-001 and CORR-002) are implemented; this is not comprehensive attack-chain coverage.
- Correlation is based on fictional identity, source, ordering, and time-window alignment. It does not prove compromise, causation, or exfiltration.
- v4 observations are environmental context only because that contract carries no user identity.
- Multi-rule overlap/alert-flood analysis, additional correlation patterns, severity/triage, and dashboard wiring remain future work.
- Local Windows rehearsal and performance acceptance remain pending.

## Verdict

**Priority 5 initial correlation implementation: PASS for branch-level automated validation.**  
**Real-world detection quality and production readiness: NOT ESTABLISHED.**  
**Local Windows/performance acceptance: PENDING.**
