# Priority 1 cross-rule evaluation

The Priority 1 additional catalogue contains twelve candidate rules:
AUTH-004–006, ACCOUNT-004–006, SESSION-001–003 and PRIV-001–003.

The authored scenario set contains 24 cases, one positive and one negative
for each rule. Evaluation dispatches every case through all six detectors
belonging to that case's event-contract family (v1 or v2). A finding from an
unrelated detector is counted as a cross-rule false positive. V1 and v2 remain
separate; a mixed-contract event batch is not accepted.

Labels are authored in the scenario definitions and are not derived from
detector output. The evaluator validates alert metadata, replays each case with
reversed event order, and reports per-rule TP/FP/TN/FN, precision, recall and
F1. A complete result requires positive and negative coverage, no replay
mismatches, and exact agreement between expected and observed rule IDs.

These 24 cases are a small functional corpus, not a representative statistical
test set. They do not establish real-world detection accuracy, operational
readiness, or performance acceptance. Existing six-rule behavior and storage
contracts remain unchanged; the new evidence store is additive and requires an
explicit new database path.
