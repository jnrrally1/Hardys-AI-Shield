# Phase 1 — final audit status (1 January 2027)

**Repository:** `jnrrally1/Hardys-AI-Shield`  
**Audited main commit:** `af9faef18cd2094f7f25561406a9135d1648aa6a`  
**Scope:** integrated rule-based P1–P8 system, corrective audits, local Windows test and benchmark evidence, and isolated dashboard/operator rehearsal.  
**Data boundary:** synthetic and fictional data only. No live University of Ghana/iEnabler systems, logs, accounts, or networks were accessed.

## 1. Current verified repository state

The main branch contains the P1–P8 integration: 62 additional rule IDs plus the original six dashboard rules, for a total catalogue of 68 rule IDs. The additional pipeline keeps its v1–v4 contract families separate and advisory. P4 is a bounded synthetic-fixture extractor/classifier, not a production raw-log parser. P5/P6 correlation and overlap grouping do not prove compromise or causation. P7 preview/triage is read-only and in-memory. P8 shares pure serialization/digest helpers without merging the separate evidence-store schemas.

The latest main commit includes the P6 clarification from PR #86 and the Phase 1 audit-status update from PR #88. It also includes the P2/P3 SQLite sidecar-protection repair from PR #87. The sidecar protection refuses initialization when related WAL, SHM, or journal sidecars exist, including symlinked sidecars, and adds isolated regression coverage. These changes do not migrate, reset, or delete existing databases.

## 2. Automated and local test evidence

| Evidence | Result | Scope |
|---|---|---|
| GitHub Actions run #426 on main commit `af9faef` | Success | Post-merge push workflow; Python tests |
| User-run latest saved Windows full-suite reports | 544 tests passed; 0 failures | Python 3.15.3; both `phase1-final-test-results.txt` and `phase1-local-test-results.txt` report OK |
| User-run focused P4/P6 modules on updated main | 40 tests passed; 0 failures | Synthetic request extractor, request classifier, and alert-overlap-control tests; includes post-PR #86 regression |
| PR #81 / Actions run #413 | Success | P4 synthetic request false-positive correction |
| PR #86 / Actions run #420 | Success; merged | P6 time-bounded shared-event-reference clarification and regression test |
| PR #87 / Actions run #421 | Success; merged | P2/P3 SQLite sidecar protection |
| PR #88 / Actions run #425 | Success; merged | Phase 1 audit-status documentation update |

An earlier Windows full-suite run reported 550 tests with two skips for Windows symlink limitations. The two latest saved result files report 544 tests and OK. These are retained as separate historical reports; this audit uses the latest saved report pair and does not try to reconcile the differing collection counts.

The Python 3.13 workflow is configured in `.github/workflows/tests.yml`. Successful CI runs establish that the configured Python 3.13 CI environment passed. The user's local Windows run was on Python 3.15.3; local Windows Python 3.13 verification has not been performed.

## 3. Corrective audit findings

### P4 — synthetic request extraction

PR #81 narrowed file-inclusion matching to explicit remote/stream or path-shaped targets and added a single percent-decoded inspection view. It also added benign parameter and encoded-indicator regressions. PR CI #413 passed and the change is merged. The latest 40-test focused local run passed on the updated main checkout.

Residual limitation: matching remains heuristic. This does not establish real-world precision/recall, support arbitrary raw logs, or make P4 a production ingestion connector.

### P6 — time-bounded event-reference membership

The P6 grouping algorithm bounds complete incident spans and rejects event-ID reuse across different contract versions. A shared event reference can intentionally appear in two separate incidents when the corresponding alerts fall outside the configured time window; consumers must not assume incident event-reference sets are globally disjoint.

PR #86 documents this contract and strengthens the regression test. Its GitHub Actions run #420 passed, and it was merged to main. The user's latest focused local run on updated main passed all 40 tests, including the P6 regression.

### P2/P3 — SQLite sidecar protection

PR #87 is merged. Its CI run #421 passed, and the resulting main commit was verified by successful post-merge CI. Local Windows test evidence is recorded above.

## 4. Synthetic benchmark evidence and limits

The local P1–P3 benchmark files report:
- P1: 24 scenarios and 168 repetitions; zero unexpected results.
- P2: 60 scenarios and 420 repetitions; zero unexpected results, checked using the report's `expected_rule_ids` schema.
- P3: 40 scenarios and 280 repetitions; zero unexpected results.

Together these are 124 synthetic scenarios and 868 repetitions. Each benchmark is marked synthetic-only and `measurement_only_no_threshold_configured`; they do not establish an acceptance threshold, production SLO, or production capacity.

The general Phase 1 performance report covers 16 workloads (sparse, dense, mixed, and same-timestamp) with 12 operations per workload. All reported correctness checks were true, there were no failed operations, replay matched, and strict parsing passed. The maximum reported workload duration was 21.337 seconds against the report's 30-second cutoff.

**Provenance limitation:** the performance report's `environment.git_commit` field is blank. The report therefore cannot be tied conclusively to the exact audited main commit. The report is retained as synthetic measurement evidence only, not as verified performance acceptance for commit `af9faef`. Its workload seed and scaling-ground-truth limitations, and its non-interruptible synchronous operation sampling, also remain as recorded in the report.

The fixed-label functional suites and authored synthetic scenarios validate expected behavior on the fixtures they contain. They are not statistically representative estimates of real-world precision, recall, false-positive rates, or attack detection effectiveness. No production throughput, capacity, latency SLA, or real-world detection-accuracy claim is made here.

## 5. Local dashboard/operator rehearsal

The dashboard was rehearsed locally with the dedicated database `data/phase1-dashboard-rehearsal.db`, created only after confirming that the target database, identity marker, and SQLite WAL/SHM/journal sidecars did not exist.

The rehearsal confirmed:
- Streamlit loaded at `127.0.0.1:8501`; the dashboard was not exposed to a LAN or public address.
- The dashboard displayed its synthetic/fictional-data and no-UG/iEnabler-connection warnings.
- Initial stored event and alert counts were zero.
- One sample-generation action produced three fictional events and one medium-severity `AUTH-001` repeated-failed-logins alert.
- A read-only read-back reported three stored events, one stored alert, and all three events marked simulated.
- The default database `data/shield.db` remained absent.
- The six pre-existing local benchmark/test evidence files remained untracked and untouched.

The rehearsal verifies the local synthetic generation, detection, persistence, and read-back path against this isolated database. It does not establish remote deployment or production readiness.

## 6. Safety and deployment boundary

- Use synthetic/fictional events only during development and this audit.
- Keep the dashboard bound to `127.0.0.1`; do not expose it to a LAN, public internet, cloud host, or UG network.
- Findings are advisory review signals. No account blocking, locking, isolation, or automated remediation is implemented.
- Existing local databases and SQLite sidecars must not be reset, deleted, overwritten, migrated, or reused for tests.
- Digests and replay checks establish local consistency, not authenticity, authorization, trusted provenance, or identity.
- No ML implementation or live collection is included in this Phase 1 audit.

## 7. Phase 1 decision

**Repository implementation and automated tests:** PASS for the documented synthetic prototype scope.  
**Current main Python CI:** PASS (post-merge run #426 on `af9faef`).  
**Latest saved local Windows Python 3.15.3 full-suite reports:** PASS (544 tests, 0 failures).  
**P4/P6 focused local regression tests on updated main:** PASS (40 tests).  
**P1–P3 synthetic scenario checks:** PASS for the reported scenarios; measurement-only, with no configured acceptance thresholds.  
**Isolated local dashboard rehearsal and persistence:** PASS (3 simulated events, 1 simulated alert; default database untouched).  
**Performance acceptance tied to the audited commit:** NOT ESTABLISHED because the performance report has no Git commit metadata and no threshold is configured.  
**Local Windows Python 3.13 verification:** NOT PERFORMED.  
**Production, institutional, or live-system readiness:** NOT CLAIMED.

This report records a CI-verified, locally rehearsed, synthetic-only rule-based prototype. It does not authorize live-system testing or production deployment. A later, separately approved pilot would require its own scope, written authorization, privacy/data safeguards, isolation, monitoring, and rollback plan. ML remains out of scope until the Phase 1 evidence and pilot gates are deliberately addressed.
