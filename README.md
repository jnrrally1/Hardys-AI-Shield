# UG iEnabler AI Shield

UG iEnabler AI Shield is an offline educational prototype for validating fictional security events, applying explainable rules, storing results in SQLite, and reviewing them in a local dashboard. It is not an official University of Ghana system and has no integration with UG or iEnabler.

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

`log_parser.py` enforces the exact event contract before detection or writes. `detections.py` currently keeps the original repeated-failed-login detector. `storage.py` uses parameterized SQLite operations, transactions, foreign keys, CHECK constraints, and stable rule IDs. `dashboard_data.py` verifies database identity and filters alerts against their event relationships. The dashboard accesses data through these interfaces.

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

Alerts persist a stable `rule_id`. The approved IDs are `AUTH-001` (repeated failed logins), `AUTH-002` (at least three distinct fictional accounts with failed logins from one simulated source in a rolling window), `AUTH-003` (successful login outside a fictional baseline), `ACCOUNT-001` (repeated MFA failures), `ACCOUNT-002` (repeated password-reset requests), and `ACCOUNT-003` (an account-lock event recorded after authentication failures). `AUTH-002` reports one alert per qualifying source and counts distinct usernames separately from event count. Its medium severity marks a pattern for review; it does not assert malicious intent. `AUTH-003` uses version-1-shaped profiles supplied to the detector; example profiles are in `app/login_baselines.py`. Hour ranges include their start and exclude their end; overnight ranges are supported.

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
- **Authenticity of the original deviation decision:** this is **not** established. One recognized deviation code can be substituted for another recognized code while keeping the envelope structurally valid, and storage/dashboard cannot detect that substitution. Schema v2 does not persist trusted baseline provenance or authenticated metadata. Independent proof would require trusted baseline provenance or authenticated metadata, which is outside this schema-v2 prototype. A structurally valid AUTH-003 alert is not proof that the claimed deviation actually occurred, and it is not evidence of malicious activity or actual UG/iEnabler behavior.

**Stage 5.3 acceptance criteria:** require rejection of missing, malformed, duplicate, and unknown deviation codes; require consistency of source, account, timestamp, count, severity, and baseline version with the linked event and metadata format; explicitly exclude detection of substitution between recognized deviation codes. Other rule IDs remain relationship contracts only; they have no detection algorithms in this prototype. Contributor event types are enforced for every persisted alert.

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

Python 3.10 or newer is required. Streamlit is the only third-party runtime dependency. Install it only if and when you choose to run the dashboard; package installation may contact the configured Python package index. The application itself has no outbound network behavior.

From the project root in the VS Code terminal:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
python -m app.setup_database --database data/shield-v2.db
$env:UG_IENABLER_SHIELD_DATABASE = (Resolve-Path .\data\shield-v2.db).Path
.\.venv\Scripts\python.exe -m streamlit run dashboard.py --server.address 127.0.0.1
```

The setup command is optional and must target a new path. The first run displays an empty database. The dashboard button creates fictional events and stores them atomically with any resulting `AUTH-001` alert. No external server, live UG system, or student account is contacted.

## Tests

Run from the project root:

```powershell
python -m unittest discover -s tests -v
```

Tests use temporary databases and fictional fixtures. They do not use the configured default database.

## Limitations

This prototype demonstrates strict simulated-data handling and basic local alert review. Its rules are educational examples, not evidence about any real incident. It is not production-ready, has no live data ingestion, no identity or access-control layer, and has not been evaluated or adopted by the University of Ghana.
