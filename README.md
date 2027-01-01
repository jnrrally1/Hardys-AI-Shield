# UG iEnabler AI Shield

UG iEnabler AI Shield is an offline educational prototype for validating fictional security events, applying explainable rules, storing results in SQLite, and reviewing them in a local dashboard. It is not an official University of Ghana system and has no integration with UG or iEnabler.

**Project root:** Run commands from the maintained repository root—the folder containing `README.md`, `dashboard.py`, and `app/`. If an older nested `UG-iEnabler-AI-Shield` copy exists, do not run commands from that separate, older duplicate.

## Safety boundaries

- Use the documented fictional accounts and simulated source identifiers only.
- Do not connect to UG networks, iEnabler, external services, APIs, or real accounts.
- Event records cannot contain passwords, PINs, tokens, IP addresses, or arbitrary extra fields.
- The dashboard binds to `127.0.0.1`; Streamlit telemetry is disabled in `.streamlit/config.toml`.
- There is no machine learning, automated response, or production monitoring.

## Architecture

```text
app/simulator.py -> app/log_parser.py -> app/detections.py
                          |                    |
                          +---- validated events/alerts
                                               v
                                  app/storage.py -> SQLite
                                               v
                         app/dashboard_data.py -> dashboard.py
```

`log_parser.py` enforces the legacy schema-v2 event contract before detection or writes. `detections.py` implements the six original dashboard rules. The additional security priorities add 62 rules across validated v1-v4 event families (68 rule IDs in total, including the original six). `app/additional_security_pipeline.py` provides a pure orchestration path for homogeneous v1-v4 batches: contract-specific detection, bounded overlap handling, independent cross-contract correlation, and read-only triage. The dashboard's additional-rule preview is in-memory and does not persist preview events or alerts. These paths remain separate from the original schema-v2 storage workflow.

### Additional security priorities P1–P8

The integrated additional-rule catalogue contains 62 rules across authentication/account recovery (P1), application/web/API/data security (P2), infrastructure/availability/integrity/monitoring (P3), synthetic request extraction and classification (P4), cross-contract correlation (P5), overlap and alert-flood control (P6), read-only dashboard triage (P7), and evidence-serialization consolidation (P8). Together with the six original detectors, the repository contains 68 rule IDs. See `docs/additional-rules/` for the priority catalogues, contracts, designs, and audits.

P4 accepts only explicitly synthetic, bounded request samples and emits sanitized v3 event metadata in memory. It is not a production request parser or a live log connector. All additional-rule findings remain advisory; the pipeline does not block, lock, suspend, or modify accounts.

P6 incident grouping is time-bounded: a shared event reference may appear in separate incidents when its alerts fall outside the configured correlation window. Consumers must not assume incident event-reference sets are globally disjoint. Reuse of an event ID across different contract versions is rejected.

### Additional evidence and evaluation paths

The dashboard and durable evidence interfaces are separate workflows; they do not share or
migrate one database automatically.

- **Dashboard:** the local Streamlit workflow uses the schema-v2 dashboard database.
- **Persistent detection batches:** the explicit-path schema-v3 store records immutable
  simulated event-batch membership and its digest. See
  [Stage 6.4 — Persistent Detection Batches](docs/stage-6/6.4-persistent-detection-batches.md).
- **Persistent evidence:** the explicit-path schema-v4 store captures replayable evidence,
  exact event snapshots, configuration and fictional baseline snapshots. See
  [Stage 6.5 — Independent Evidence Verification](docs/stage-6/6.5-independent-evidence-verification.md).
- **Testing and evaluation:** Stage 7 documents functional, integration, adversarial and
  database-integrity coverage. The
  [Stage 7.7 evaluation report](docs/stage-7/7.7-final-evaluation-report.md) remains
  provisional until local benchmark reports are analyzed and the performance acceptance
  gate passes.

The schema-v3 and schema-v4 stores are developer-facing explicit-path interfaces. Do not
point the dashboard's `UG_IENABLER_SHIELD_DATABASE` environment variable at either store.

## Simulated event contract

Each event has exactly these six fields:

| Field | Type and accepted values |
|---|---|
| `event_id` | String `SIM-<32 lowercase hex characters>-<4 digits>` |
| `username` | One of `fictional_user_01` through `fictional_user_05`; surrounding whitespace and letter case are normalized |
| `event_type` | `login_failed`, `login_success`, `mfa_failed`, `password_reset_requested`, or `account_locked` |
| `simulated_source_id` | `sim_src_01`, `sim_src_02`, or `sim_src_03` |
| `timestamp` | A real calendar timestamp in canonical UTC form, for example `2026-01-15T09:00:00Z` |
| `simulated` | Boolean `true` only |

Unknown fields, malformed values, duplicate IDs, and events not explicitly marked simulated are rejected without echoing submitted values. `source_ip` is not part of the contract.

Event types have precise meanings **inside this fictional test generator only**:

- `login_failed`: the simulator records a sign-in attempt that it labels unsuccessful.
- `login_success`: the simulator records a sign-in attempt that it labels successful.
- `mfa_failed`: the simulator records a multi-factor verification attempt that it labels unsuccessful.
- `password_reset_requested`: the simulator records a request to begin a password-reset flow; it does not contain or change a password.
- `account_locked`: the simulator records that its fictional account state was marked locked.

These labels are invented test inputs. They do not describe or provide evidence of actual University of Ghana or iEnabler behavior, events, accounts, or incidents.

The legacy schema-v2 dashboard persists a stable `rule_id` for its original six detectors. Their IDs are `AUTH-001` (repeated failed logins), `AUTH-002` (at least three distinct fictional accounts with failed logins from one simulated source in a rolling window), `AUTH-003` (successful login outside a fictional baseline), `ACCOUNT-001` (repeated MFA failures), `ACCOUNT-002` (repeated password-reset requests), and `ACCOUNT-003` (an account-lock event recorded after authentication failures). `AUTH-002` reports one alert per qualifying source and counts distinct usernames separately from event count. Its medium severity marks a pattern for review; it does not assert malicious intent. `AUTH-003` uses version-1-shaped profiles supplied to the detector; example profiles are in `app/login_baselines.py`. Hour ranges include their start and exclude their end; overnight ranges are supported.

The ACCOUNT detector defaults are 3 `mfa_failed` events within 600 seconds (medium severity), 3 `password_reset_requested` events within 3600 seconds (low severity), and at least 3 `login_failed` and/or `mfa_failed` events in the 300 seconds before an `account_locked` event (medium severity). The repeated-event rules return at most one strongest-window alert per fictional username, with ties selecting the earliest endpoint. ACCOUNT-003 returns one alert per qualifying lock and links the lock with its same-account preceding failures; it permits those failures to come from different valid simulated sources. Its timestamps establish temporal ordering and account association only. They do not prove that the failures caused the lock.

All three ACCOUNT detectors accept event thresholds or minimum failure counts only as exact integers from **2 through 100**, and time windows only as exact integers from **1 through 86,400 seconds**. Booleans, floats, strings, zero, negative values and values above those limits are rejected. These bounds are also enforced when storage validates alert metadata and when the dashboard independently verifies saved alerts. Numeric fields in the description envelopes are length-limited before integer conversion. The approved defaults above remain unchanged.

ACCOUNT rules use strict versioned description envelopes because schema v2 has no dedicated threshold, window, or count columns. Their exact forms are:

```text
Repeated fictional MFA failures; ACCOUNT001_META:v1|threshold=3|window=600|count=3
Repeated fictional password-reset requests; ACCOUNT002_META:v1|threshold=3|window=3600|count=3
Simulated account lock recorded later than authentication failures; ACCOUNT003_META:v1|threshold=3|window=300|failure_count=3|count=4|lock_event=SIM-<32 lowercase hex characters>-<4 digits>
```

The count and event ID values vary with the contributors. Storage and dashboard checks compare the metadata with linked events, including required event types, timestamps, thresholds, accounts, and windows. These checks establish format and consistency, not authenticity: because schema v2 does not authenticate alert metadata, a structurally valid replacement of a threshold or window may not be distinguishable if it remains consistent with the linked events. The same simulated-only boundary applies: these rule outputs are educational signals, not evidence about actual UG/iEnabler behavior or malicious intent.

Because schema version 2 has no AUTH-003-specific columns, its description uses a strict metadata envelope, for example: `Successful fictional login was outside simulated baseline; AUTH003_META:v1|baseline=1|count=1|source=sim_src_01|deviations=outside_permitted_utc_hours`. The only accepted deviation codes are `outside_permitted_utc_hours` and `unapproved_simulated_source_id`, in that order when both are present.

AUTH-003 checks cover three different things:

- **Metadata format:** storage and dashboard reject descriptions that do not follow the exact envelope, including missing, malformed, duplicate, or unknown fields and deviation codes.
- **Metadata consistency:** they compare the stored account, source, timestamp, count, severity, baseline version, and recognized deviation code format with the one linked simulated successful-login event.
- **Authenticity of the original deviation decision:** storage and the dashboard's relationship/metadata checks do not authenticate it; a structurally valid recognized-code substitution can pass those checks. The Stage 5.6 reviewer explanation separately replays the linked event against the current in-code version-1 baseline and withholds the explanation when the codes disagree. This replay checks consistency with the baseline currently installed in the project. It does not prove who authorized that baseline or that it is the baseline provenance used when the alert was originally generated. Independent provenance requires trusted or authenticated baseline data, which is outside schema v2. A structurally valid AUTH-003 alert is not evidence of malicious activity or actual UG/iEnabler behavior.

Storage and dashboard relationship checks enforce permitted contributor event types for every persisted alert. When the current session has the exact original batch, the dashboard's reviewer explanation replays the selected rule against that batch and current detector defaults. For AUTH-003, that replay can identify a mismatch with the current in-code baseline, but it does not authenticate the provenance or authorization of that baseline. Stored schema-v2 metadata by itself remains unauthenticated, and consistency checks alone cannot prove that the original deviation decision was genuine.

## SQLite schema version 2

Version 2 adds `simulated_source_id` to `security_events` and `rule_id` to `alerts`, constrains the five event types, fictional accounts/source IDs, severity and canonical UTC timestamp shape, and records normalized alert-event links in `alert_events`. Dashboard verification checks the marker/database UUID, schema version, required columns, constraints, foreign keys, and SQLite integrity using read-only access. Incompatible or version 1 databases are rejected without writes. No automatic migration exists.

### Existing database preservation and explicit setup

The existing default database at `data/shield.db` and its marker are preserved. The dashboard keeps that as its default path and will refuse it if it is not a compatible v2 database; it will not switch paths automatically.

To use v2, first choose a **new path that does not already exist**. The explicit setup command below creates an empty database and marker at that path; it never runs automatically:

```powershell
python -m app.setup_database --database data/shield-v2.db
$env:UG_IENABLER_SHIELD_DATABASE = (Resolve-Path .\data\shield-v2.db).Path
```

Back up the existing `data` folder, including any SQLite `-wal`, `-shm`, or `-journal` files and marker, to a separate location before any manual recovery work. Keep that backup unchanged. If v2 setup is interrupted and leaves a partial database or marker, do not delete or reuse those paths automatically; select another unused path after preserving the partial files for inspection. Never replace the existing database or marker to make verification succeed.

## Windows 11 setup and dashboard

Python 3.10 or newer is required. The configured GitHub Actions workflow validates on Python 3.13; it does not test every supported Python version. Streamlit is the only third-party runtime dependency. Install it only if and when you choose to run the dashboard; package installation may contact the configured Python package index. The application itself has no outbound network behavior.

From the project root in the VS Code terminal:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
python -m app.setup_database --database data/shield-v2.db
$env:UG_IENABLER_SHIELD_DATABASE = (Resolve-Path .\data\shield-v2.db).Path
.\.venv\Scripts\python.exe -m streamlit run dashboard.py --server.address 127.0.0.1
```

The setup command is optional and must target a new path. The first run displays an empty database. The dashboard sample button creates fictional events and stores them atomically with any resulting `AUTH-001` alert only; it does not run all six detectors. Use the separate **Run fixed fictional evaluation** control or dedicated test fixtures to demonstrate all six rules. No external server, live UG system, or student account is contacted.

### Reviewer-facing dashboard

The dashboard includes a rule guide for all six implemented rules and an alert investigation explanation. The schema v2 stores event-to-alert links but not the original detection batch. Therefore database records alone cannot establish the original detector input, and the dashboard does not replay against all stored events. It retains the exact event batch in the current Streamlit session only for alerts generated and saved by that session. For those alerts, it validates the stored relationships and replays against that exact batch before showing the qualification. For older alerts or alerts whose in-session batch is unavailable, it withholds the replay-based explanation and says the original context is unavailable. It does not infer batch membership from event attributes or rely on the free-form description as proof.

Explanations are computed across the presented alert set. If two valid records have the same rule, contributors, account, detection time, severity, and rule-specific metadata but different alert IDs, neither gets a replay explanation; the dashboard reports the duplicate ambiguity. Distinct alerts from the same rule remain explainable when their original batch context is available.

The **Run fixed fictional evaluation** button runs the existing in-memory Stage 5.5 harness only when explicitly selected. It does not call the random event simulator, use current time to alter scenarios, or write results to SQLite or project data files. Scenario-level metrics score scenario/rule pairs; alert-level metrics compare individual alerts one-to-one. Invalid-input checks are shown separately. An incomplete run remains visibly incomplete, and detector exceptions are listed. All scenarios are authored fiction: these metrics do not measure real-world UG/iEnabler effectiveness.

The dashboard replay uses the current code and the current fictional version-1 login baseline. It improves reviewability but is not authenticated provenance. In particular, schema-v2 storage metadata alone cannot prove who supplied a baseline or establish real-world security claims.

## Tests

Run from the project root:

```powershell
python -m unittest discover -s tests -v
```

Tests use temporary databases and fictional fixtures. They do not use the configured default database.

## Stage 5.5 fictional evaluation

Run the deterministic offline scenario harness from the project root:

```powershell
python -m app.evaluation
```

The harness evaluates 18 fixed, fictional event scenarios against all six current rules and separately checks invalid event batches, configurations, and the fictional AUTH-003 baseline. It prints scenario-level confusion counts and metrics, alert-level exact one-to-one matching results, invalid-input checks, and any failures. It uses fixed UTC timestamps and stable fixture IDs; it does not use the random simulator, current time, the dashboard, a database, or network services.

Scenario-level results score each valid scenario against each rule, so true negatives are limited to this deliberately authored scenario-by-rule matrix. Alert-level matching requires the same rule ID, related event IDs, account, timestamp, and complete expected detector output. The rule ID is part of the match key, so two different rules cannot satisfy each other's expected alerts. Multiple alerts expected for one scenario are matched one-to-one; extras are false positives and missing alerts are false negatives. Invalid-input rejection checks are reported separately and are not treated as true negatives.

Some existing interfaces do not expose all context as dedicated fields. AUTH-001 aggregates a username's failures across sources but does not return a source field; evaluation checks its exact event IDs and those fixture events' source IDs. AUTH-002 has no dedicated source property, so evaluation checks its source-bearing description and the related event records; storage/dashboard additionally require the linked events to share one source. Schema v2 also does not store a general structured count/window for every rule. The harness compares the full detector output before persistence and uses the strongest persisted evidence available—linked event IDs, stored description/timestamp, and independent dashboard relationship verification—after persistence. A dashboard acceptance is not treated as proof of unpersisted metadata authenticity.

The evaluation fixtures and their expected results are fictional test labels only. Precision, recall, F1, and confusion counts from this small authored catalogue do **not** estimate real-world detection performance or provide evidence about UG/iEnabler security. AUTH-003 retains the schema-v2 provenance limitation documented above: storage and relationship/metadata checks cannot authenticate the original baseline provenance. The reviewer explanation can compare the stored codes with the current in-code baseline, but that consistency replay is not authenticated provenance.

Persistence integration tests use unique temporary databases. They do not read or write `data/shield.db`; no evaluation setup command is required.

## Limitations

This prototype demonstrates strict simulated-data handling and basic local alert review. Its rules are educational examples, not evidence about any real incident. It is not production-ready, has no live data ingestion, no identity or access-control layer, and has not been evaluated or adopted by the University of Ghana.


## Documentation and handover

The operator workflow and technical handover are documented in [`docs/stage-8/`](docs/stage-8/):

- [User and operator guide](docs/stage-8/8.2-user-and-operator-guide.md)
- [Architecture and security boundaries](docs/stage-8/8.3-architecture-and-security-boundaries.md)
- [Local demonstration runbook](docs/stage-8/8.4-local-demonstration-runbook.md)
- [Demonstration script and presentation source](docs/stage-8/8.5-demonstration-script-and-presentation.md)
- [Project handover and release-readiness checklist](docs/stage-8/8.6-project-handover-and-release-readiness-checklist.md)
- [Final documentation and repository consistency audit](docs/stage-8/8.7-final-documentation-and-repository-consistency-audit.md)

**Current status:** the original Stage 8 handover and the P1–P8 additional security priorities are merged to `main`; the integrated catalogue contains 68 rule IDs. P4 synthetic-request extractor hardening is merged and its PR CI passed. This branch proposes the final P6 time-bounded event-reference clarification and README alignment; its CI and merge are pending. Stage 7.5 measured performance acceptance remains pending matching local benchmark reports, analysis, and an `accepted=true` gate. The project remains an offline educational prototype, not a production or official University of Ghana system.
