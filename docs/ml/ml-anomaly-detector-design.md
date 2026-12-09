# Design: independent synthetic ML anomaly detector

**Status:** Proposal only — implementation requires explicit approval.  
**Target integration base:** 83c13bdb407840fab4e578f1db623a5574903b98  
**Scope:** Synthetic data only; advisory alerts only.

## 1. Goals and non-goals

Build a genuine statistical anomaly detector that complements, rather than replaces, the existing v1-v4 rule detectors. Evaluation must measure behavior on independent labels and held-out anomaly families that existing rules do not explicitly encode.

Non-goals: connecting to UG/iEnabler, ingesting production/student records, changing v1-v4 contracts, changing evidence-digest formats, training on live data, automatically blocking or locking accounts, or merging ML decisions into an enforcement path.

## 2. Unified feature layer over v1-v4

Add a new versioned feature schema (for example shield-feature-v1) behind a pure adapter. Each input batch is first validated by its existing event-contract normalizer. The adapter then maps validated events into stable typed features while retaining the original contract version and source event IDs.

Proposed feature groups:

- Identity/context: synthetic actor key, synthetic source key, target/owner relationship, actor role, contract version and event family.
- Time/sequence: UTC event time, inter-event gaps, session duration, event counts per fixed window, sequence transition counts, periodicity and deviation from a generated baseline.
- Authentication/session: success/failure proportions, reset frequency, session churn and authentication/authorization mismatch counts.
- API/web: request volume, distinct endpoint classes, method distribution, response-class distribution, parameter-profile distribution and rate-limit ratios.
- Data activity: read/download/export/delete/update counts, synthetic record-volume bands, category mix, authorization outcomes and actor-to-owner relationships.
- Infrastructure context: health/availability/latency/resource trends with source/time association only; no user attribution inferred from infrastructure events.

Every feature has a stable name, type, unit, allowed range, null/unknown policy and provenance mapping. Use UTC, explicit numeric units and bounded aggregation windows. Missing values remain distinguishable from zero. Categorical values are encoded from a versioned vocabulary; numeric features are scaled using parameters fitted on training data only.

The adapter must be deterministic for a fixed input and feature-schema version. It must not mutate source events, invent missing identity, add fields to event contracts, or serialize features into the existing evidence digest. Feature records and model artifacts use a separate version namespace.

## 3. Independent labelled synthetic behavioural dataset

Create a generator in a new ML-evaluation package, separate from all rule fixtures and scenario builders. It must not import rule detector functions, rule thresholds, rule-generated alerts or existing rule scenario labels. Generate event streams first; assign ground-truth labels through independent scenario definitions.

Each generated dataset records generator version, seed, feature-schema version, scenario-family version, synthetic actor/source namespace, event-time range, normal/anomalous label, anomaly category, anomaly-family ID and split assignment. Use deterministic seeds and disjoint synthetic identifiers.

Normal behavior should include ordinary variability: weekday/weekend patterns, benign bursts, account-specific baselines, occasional retries, realistic session churn and category mix. Anomalies should include known patterns and held-out families not represented by an existing rule predicate. Candidate held-out families include gradual behavioral drift, unusual but low-volume sequence changes, coordinated low-and-slow activity, abnormal transitions between common actions, and context-specific deviations from an actor's generated baseline. These are design examples, not detection guarantees.

Keep dataset labels independent of detector output. Do not label an event anomalous merely because a rule fires. Where useful, generate matched normal/anomalous pairs differing in one controlled behavioral property, but also include multi-factor and naturally variable streams.

### Data splits and leakage controls

- Split by synthetic actor and source groups, not by randomly shuffling individual events, so near-identical streams cannot leak across training and evaluation.
- Use chronological separation within training/validation groups where sequence history matters.
- Reserve an untouched final test set containing anomaly families and parameter ranges not used for model selection.
- Tag anomaly families as rule-covered, rule-adjacent or rule-uncovered, and report held-out results separately.
- Fit scaling, encoders, baselines and thresholds only on training/validation data; never fit them on the final test set.
- Ensure all events belonging to one scenario/session remain in one split.

## 4. ML detector and advisory alert contract

Candidate first model: Isolation Forest, trained unsupervised on normal synthetic training windows only. It is a conventional statistical model, not an LLM. Compare it with a simple statistical baseline before considering more complex algorithms. Model selection is based on validation data and fixed evaluation criteria, not on the final holdout.

Define a separate output contract such as ml-anomaly-alert-v1, with at least:

- alert_id, contract_version, detector_id, model_version and feature_schema_version;
- synthetic actor/source references, category and affected window;
- contributing synthetic event IDs and first/last observation timestamps;
- anomaly score, score direction, frozen threshold-policy ID and calibrated review band (if calibration is supported);
- concise human-readable evidence summary plus a bounded list of the most unusual feature values;
- status: advisory_review and an explicit action: none (or equivalent no-action field).

Do not present an Isolation Forest score as a probability. Store its direction and threshold policy explicitly. Any feature explanation must use a documented method (for example, largest normalized deviations from the actor baseline); do not claim exact per-feature causal attribution from the model. Reject malformed, out-of-range or non-finite scores. The output contract must contain no command, lock, suspend, block or remediation field.

Keep ML alert IDs, serialization, storage and digests separate from existing v1-v4 event and evidence contracts. Initial implementation should be in-memory and synthetic-only; persistence is a separate future design decision.

## 5. Evaluation harness: rules-only vs ML-only vs combined

Evaluate all three systems against the same independently labelled dataset and frozen split:

1. Rules-only: run the current rule catalogue unchanged.
2. ML-only: run the trained anomaly detector without rule outputs as features, labels or threshold inputs.
3. Combined: union or explicitly documented score-level fusion of the two independent alert sets, followed by deterministic deduplication for counting. The first implementation should prefer transparent union semantics; learned fusion requires separate approval and a separate training protocol.

Report precision, recall, false-positive rate, false-negative rate, TP/FP/TN/FN, alert volume and category support for every anomaly category. Also report macro and micro aggregates, precision-recall curves or PR-AUC where appropriate, and false-positive rate at the selected review threshold. For sparse anomalies, include confidence intervals or repeated-seed distributions rather than presenting a single point estimate as stable.

Choose thresholds using validation data only, freeze them before final holdout evaluation, and report the selected threshold policy. Show results separately for rule-covered and rule-uncovered held-out anomalies so a high aggregate score cannot conceal failure on novel behavior. Record category prevalence and positive/negative example counts behind every metric.

Combined evaluation must distinguish duplicate alerts from unique correctly detected scenarios. A rule and an ML alert for one labelled anomaly count as one detected scenario for scenario-level recall, while both alert records remain visible in alert-volume and overlap reporting. False positives are counted against independently labelled normal scenarios, not inferred from absence of rule alerts.

## 6. Reproducibility, safety and acceptance gates

- Pin dependency versions, generator seeds, dataset IDs, model parameters, feature schema and evaluation code version.
- Persist training/evaluation metadata and model hashes separately from event-evidence digests.
- Test deterministic generation, split isolation, label independence, non-finite features/scores, schema rejection and no database/network access.
- Stress-test large synthetic batches, missing features, category imbalance and distribution shift.
- Require the full existing unittest suite plus dedicated ML evaluation tests to pass before a model PR is considered.
- Keep all outputs advisory. The model cannot stop, delay, block, lock, suspend or modify a user/account, and no live-system integration is permitted.

## 7. Proposed implementation sequence (after approval)

1. Implement and test shield-feature-v1 with v1-v4 contract fixtures.
2. Implement the independent seeded synthetic generator and documented held-out split.
3. Implement the Isolation Forest baseline trained on normal synthetic training windows.
4. Implement the separate ML advisory alert validator and in-memory output.
5. Implement the rules-only / ML-only / combined evaluation harness and publish per-category metrics.
6. Independently review leakage controls, label independence, false-positive analysis and advisory-only guarantees.

**No model, training pipeline, feature layer or dataset generator is implemented by this proposal. Approval is required before that work begins.**
