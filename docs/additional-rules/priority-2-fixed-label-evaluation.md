# Priority 2 fixed-label evaluation

`app.priority2_evaluation` runs the full 30-rule detector registry against
explicitly labelled synthetic v3 scenarios. Each scenario has a unique ID, one
strict v3 event batch, and the exact expected set of rule IDs. The evaluator
reports per-rule TP/FP/FN/TN, precision, recall, F1, positive/negative coverage,
and independent-replay status.

The default evaluation scope is all 30 rules. A report is complete only when every
required rule has at least one positive and one negative scenario and every
scenario's detector output passes the independent replay verifier. Partial scopes
are available for focused unit tests, not as a substitute for the full catalogue.

No representative fixed-label corpus is claimed by this harness alone. A full
catalogue evaluation requires a reviewed synthetic dataset with positive and
negative scenarios for every rule. Metrics are scenario-level and do not establish
real-world detection performance.
