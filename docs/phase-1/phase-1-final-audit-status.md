# Phase 1 — final audit status (1 January 2027)

**Repository:** `jnrrally1/Hardys-AI-Shield`  
**Audited main commit:** `8c70589eafe6f319867e36580ee6e0d0a31fa6e9`  
**Scope:** integrated rule-based P1–P8 system, focused corrective audits, Windows test evidence, Python CI compatibility, and remaining operator acceptance.  
**Data boundary:** synthetic and fictional data only. No live University of Ghana/iEnabler systems, logs, accounts, or networks were accessed.

## 1. Current verified repository state

The main branch contains the P1–P8 integration: 62 additional rule IDs plus the original six dashboard rules, for a total catalogue of 68 rule IDs. The additional pipeline keeps its v1–v4 contract families separate and advisory. P4 is a bounded synthetic-fixture extractor/classifier, not a production raw-log parser. P5/P6 correlation and overlap grouping do not prove compromise or causation. P7 preview/triage is read-only and in-memory. P8 shares pure serialization/digest helpers without merging the separate evidence-store schemas.

The latest main commit includes the Priority 2/3 SQLite sidecar-protection repair from PR #87. It refuses initialization when related WAL, SHM, or journal sidecars exist, including symlinked sidecars, and adds isolated regression coverage. The repair does not migrate, reset, or delete existing databases.

## 2. Automated and local test evidence

| Evidence | Result | Scope |
|---|---|---|
| GitHub Actions run #422 on main commit `8c70589` | Success | Python 3.13 workflow; dependency installation, compile, complete test suite |
| User-run Windows full suite on main | 550 tests passed; 2 skipped; 0 failures | Python 3.15.3; skips were Windows symlink limitations |
| User-run focused P4/P6 modules | 40 tests passed; 0 failures | Synthetic extractor, classifier, and alert-overlap-control tests |
| PR #81 / Actions run #413 | Success | P4 synthetic request false-positive correction |
| PR #86 / Actions run #420 | Success; merged 1 January 2027 | P6 time-bounded shared-event-reference clarification and regression test |
| PR #87 / Actions run #421 | Success; merged | P2/P3 SQLite sidecar protection |

The Python 3.13 workflow is configured in `.github/workflows/tests.yml`. The successful main run #422 establishes that the configured Python 3.13 CI environment passed. The user's local Python 3.15.3 full-suite and focused-module results are separate Windows evidence. Python 3.13 was not installed locally, so a local Windows Python 3.13 run has not been performed.

## 3. Corrective audit findings

### P4 — synthetic request extraction

PR #81 narrowed file-inclusion matching to explicit remote/stream or path-shaped targets and added a single percent-decoded inspection view. It also added benign parameter and encoded-indicator regressions. PR CI #413 passed and the change is merged. The user's 40-test focused run passed on the current main checkout.

Residual limitation: matching remains heuristic. This does not establish real-world precision/recall, support arbitrary raw logs, or make P4 a production ingestion connector.

### P6 — time-bounded event-reference membership

The P6 grouping algorithm bounds complete incident spans and rejects event-ID reuse across different contract versions. A shared event reference can intentionally appear in two separate incidents when the corresponding alerts fall outside the configured time window; consumers must not assume incident event-reference sets are globally disjoint.

PR #86 adds this explicit contract to the P6 audit documentation and README and strengthens the regression test to assert that the shared reference is retained in both incidents. Its GitHub Actions run #420 passed, and it was merged to `main` on 1 January 2027 (merge commit `5107effbce7cd1666795d124b575ac6cce5acc4f`). The new regression passed in PR CI. The user's earlier 40-test focused run was performed before this merge and therefore did not include the new regression; rerun the focused P6 tests on updated `main` as a final local confirmation.

### P2/P3 — SQLite sidecar protection

PR #87 is merged. Its CI run #421 passed, and the resulting main commit was verified by successful post-merge run #422. Local Windows testing reported 550 total tests passed with two symlink-related skips.

## 4. Performance and accuracy limits

The fixed-label functional suites and authored synthetic scenarios validate expected behavior on the fixtures they contain. They are not statistically representative estimates of real-world precision, recall, false-positive rates, or attack detection effectiveness.

The local benchmark/evidence files are operator-generated and remain untracked local evidence. Their commit/environment association and acceptance criteria must be reviewed together before claiming measured performance acceptance. No production throughput, capacity, latency SLA, or real-world detection-accuracy claim is made here.

## 5. Safety and deployment boundary

- Use synthetic/fictional events only during development and this audit.
- Keep the dashboard bound to `127.0.0.1`; do not expose it to a LAN, public internet, cloud host, or UG network.
- Findings are advisory review signals. No account blocking, locking, isolation, or automated remediation is implemented.
- Existing local databases and SQLite sidecars must not be reset, deleted, overwritten, migrated, or reused for tests.
- Digests and replay checks establish local consistency, not authenticity, authorization, trusted provenance, or identity.
- No ML implementation or live collection is included in this Phase 1 audit.

## 6. Remaining acceptance work

1. PR #86 is merged after its CI passed. Verify post-merge CI and rerun the focused P6 regression on the updated main checkout.
2. Complete the local performance evidence review: confirm the reports were generated from the same exact checkout and Python environment, inspect all report metadata, and run the repository's acceptance validator if its required inputs and thresholds are satisfied. Do not alter or delete the existing local evidence files.
3. Keep Python 3.13 local Windows verification marked untested unless that interpreter is installed and the full suite is run there. The configured CI run is already green.
4. Complete the local dashboard/operator rehearsal only with an explicitly new unused database path after checking for the database, identity marker, and SQLite sidecars. Do not touch the existing default database.

## 7. Phase 1 decision

**Repository implementation and automated tests:** PASS for the documented synthetic prototype scope.  
**Current main Python 3.13 CI:** PASS (run #422).  
**User's local Windows Python 3.15.3 full suite:** PASS (550 passed, 2 skipped).  
**P4 focused tests:** PASS (included in the user's 40-test focused run).  
**P6 focused tests:** PR #86 regression passed in CI and is merged; local focused re-verification on the updated main checkout remains pending.  
**Local measured performance acceptance:** PENDING final evidence review and acceptance-gate confirmation.  
**Production, institutional, or live-system readiness:** NOT CLAIMED.

This report records a CI-verified, synthetic-only rule-based prototype. It does not authorize live-system testing or production deployment.
