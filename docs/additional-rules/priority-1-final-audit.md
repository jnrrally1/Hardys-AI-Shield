# Priority 1 final branch audit

**Branch:** `additional-rules/priority-1-core-security`  
**Pull request:** #52 (open; based on `main`)  
**Audited head before this audit record:** `7fbf29e0d5f7b52936e8bf39d7717eb91ade7925`  
**Baseline:** `main` at `def29341fdcb4a569a70d84a182aacc1d88eed81`  
**CI:** GitHub Actions run `48132484440`, compile step and full test-suite step succeeded.

## Scope and implementation

The branch adds twelve rules:
- AUTH-004–006 and ACCOUNT-004–006 on the unchanged original v1 event schema.
- SESSION-001–003 and PRIV-001–003 on strict additive event-contract v2.

It includes strict rule/alert contracts, a v1/v2 event-contract dispatcher,
independent replay verifiers for both contract families, a separate evidence
store and read-only reviewer adapter, and a fixed-label evaluation suite.

The 24 authored synthetic scenarios contain one positive and one negative case
for each additional rule. The combined evaluator dispatches each scenario
through all six detectors in its own contract family and counts cross-rule
findings. It keeps v1 and v2 separate, validates alerts through their
independent replay verifiers, and checks reverse-order determinism. The current
functional suite expects TP=1, FN=0, FP=0 and TN=11 for each rule across the
12 scenarios belonging to its contract family.

A bounded benchmark harness reports timing and throughput but has no configured
acceptance threshold.

## Compatibility audit

The branch is based on the original main baseline. The branch comparison
reports its implementation, test and documentation paths as additions; it
does not modify or delete existing tracked files. The original six-rule parser,
schema-v2 storage, dashboard and evidence semantics remain unchanged.

The additional evidence store uses a separate explicitly selected path,
exclusive file creation, and refuses the legacy default database path and
existing files. Tests use temporary databases only.

## Security and evidence limitations

- All events and identities are fictional and synthetic.
- No live University of Ghana/iEnabler systems are contacted or tested.
- No real credentials, tokens, sessions, IP addresses or personal records are
  collected.
- Findings are advisory indicators, not proof of account compromise, abuse,
  privilege escalation or malicious intent.
- Independent replay verifies consistency with the supplied synthetic events
  and configuration; it does not authenticate event origin or baseline
  provenance.
- No automatic blocking or remediation is performed.

## Remaining acceptance work

1. Run the benchmark on the user's intended local Windows machine and Python
   environment. No performance threshold has been agreed or passed.
2. Pull the branch locally and complete the planned Windows rehearsal.
3. Review the integration branch after all three priorities are combined.
   This branch is not merged into `main`.

## Verdict

**Branch-level automated validation: PASS.**  
**Local performance and Windows acceptance: PENDING.**  
**Production readiness: NOT CLAIMED.**
