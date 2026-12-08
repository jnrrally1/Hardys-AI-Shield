# Additional Detection Rules — Integration and Merge Plan

## Baseline

All priority branches were created from the same main commit:

`def29341fdcb4a569a70d84a182aacc1d88eed81`

The original `main` branch remains unchanged. The integration branch is a staging target only; it is not the final main branch.

## Branches

- `priority-1-core-security`: authentication and account rules compatible with current event types, plus reserved session/privilege rules requiring a future event contract.
- `priority-2-application-security`: web, API, and data rules requiring versioned application telemetry.
- `priority-3-advanced-monitoring`: system, availability, and integrity rules requiring versioned operational telemetry.
- `integration-additional-detection-rules`: receives completed, audited priority branches in dependency order.

## Seven-step delivery process

1. **Investigate and catalogue:** compare every candidate with existing rule semantics, parser event types, storage, dashboard, evidence verifier, evaluation catalogue, and performance tooling. Reject duplicates and unsupported assumptions.
2. **Create isolated branches:** each priority branch starts from the same verified baseline. Do not develop one priority directly on another priority's branch.
3. **Implement in batches:** work in small batches (normally three rules), each with stable IDs, bounded parameters, deterministic ordering, and documented semantics.
4. **Add validation and evidence:** positive, negative, boundary, malformed, adversarial, interaction, and zero-alert tests; independent replay; explicit versioned event/evidence contracts.
5. **Audit and CI:** inspect diffs, run branch CI, verify all tests and compatibility checks. Fix failures before integration.
6. **Integrate priority branches:** merge each audited priority branch into this integration branch in dependency order. Re-run the full suite after every integration. Resolve conflicts without changing existing contracts silently.
7. **Final integration audit:** verify unique rule IDs, complete test/evidence coverage, no regressions in original six rules, unchanged legacy schemas, documentation consistency, and green CI. Only then open a final PR to main. Do not merge it without the user's explicit instruction.

## Contract isolation

The original parser, schema-v2 dashboard DB, schema-v3 batch store, Stage 6.2 evidence v1, Stage 6.5 evidence verifier, and schema-v4 evidence store must remain backward compatible. Additional rule IDs must not be inserted silently into existing fixed contracts. If new event types or evidence fields are required, introduce an explicit versioned contract and independent compatibility tests.

## Required final acceptance

- All implemented rules have unique IDs and no semantic duplication.
- Each rule has documented data dependencies, logic, thresholds/windows, severity rationale, false-positive considerations, and limitations.
- Complete synthetic labelled scenario coverage exists.
- Independent verifier detects missing, extra, altered, or out-of-batch evidence.
- Existing six-rule tests and all schema-v2/v3/v4 tests remain green.
- No default or ignored local DB path is read, created, migrated, or reset.
- No live UG/iEnabler infrastructure or real data is used.
- All three priority branch CI runs and the integration branch CI pass.
- A final main PR is created only after the integration audit; merging remains a separate approval step.

## ML phase boundary

The ML engine is a later, separate phase after the expanded deterministic rule set is integrated and evaluated. It will receive a versioned rule catalogue and independently labelled synthetic datasets. Rule alerts must not be treated as unquestionable ground truth; disagreements and false positives must be represented in the labels and evaluation.
