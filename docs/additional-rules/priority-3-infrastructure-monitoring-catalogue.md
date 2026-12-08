# Priority 3 — Infrastructure, Availability, Integrity and Monitoring Rule Catalogue

**Status:** Investigation and candidate catalogue  
**Baseline:** `main` at `def29341fdcb4a569a70d84a182aacc1d88eed81`  
**Branch:** `additional-rules/priority-3-infrastructure-monitoring`  
**Scope:** Synthetic infrastructure-health, service-availability, integrity and telemetry-monitoring indicators only.  
**Safety:** Offline/local evaluation using fictional events. No probing, scanning, telemetry collection, or testing against University of Ghana/iEnabler or any live infrastructure.

## 1. Design constraints

- The existing six-rule event contract, Priority 1 v2 contract, and Priority 2 v3 contract remain unchanged.
- Priority 3 will use a separately versioned strict event contract. Events must be explicitly synthetic, bounded, typed, and free of raw logs, hostnames, IP addresses, command lines, secrets, credentials, file contents, or personal records.
- Expected values and baselines must be supplied explicitly as versioned synthetic fixtures. No built-in trusted baseline, trusted signing key, or authenticated provenance is implied.
- Integrity checks may compare a supplied SHA-256 digest with an independently supplied expected digest. A matching digest establishes only equality relative to that expected value, not authenticity or trusted origin.
- All detections are advisory indicators. No automated blocking, remediation, restart, isolation, or production integration.
- Thresholds are initial synthetic parameters for evaluation, not production SLOs or claims about real infrastructure.

## 2. Candidate catalogue

### INFRA — Infrastructure health (5)

| Rule ID | Name | Proposed logic | Initial synthetic parameters |
|---|---|---|---|
| INFRA-001 | Missing service heartbeat | Detect a missing expected heartbeat for a fictional service within an explicit observation interval. | Configurable heartbeat interval and grace period |
| INFRA-002 | Repeated service health failures | Detect consecutive failed synthetic health observations for one service. | 3 failures / 300s |
| INFRA-003 | Sustained resource pressure | Detect CPU, memory, or storage utilization above an explicit synthetic threshold for a sustained window. | 90% / 300s |
| INFRA-004 | Service restart churn | Detect excessive restart observations for one fictional service. | 4 restarts / 600s |
| INFRA-005 | Dependency state inconsistency | Detect a service marked healthy while a declared synthetic dependency is explicitly unhealthy or unavailable. | Same observation window |

### AVAIL — Service availability and capacity (5)

| Rule ID | Name | Proposed logic | Initial synthetic parameters |
|---|---|---|---|
| AVAIL-001 | Elevated response latency | Detect repeated synthetic latency observations above an explicitly supplied service threshold. | 5 observations / 300s |
| AVAIL-002 | Error-rate spike | Detect an elevated ratio of synthetic failed requests to total requests. | Minimum 20 observations; error ratio 20% |
| AVAIL-003 | Queue backlog growth | Detect sustained queue depth above a configured synthetic bound. | Depth 1,000 for 300s |
| AVAIL-004 | Capacity saturation | Detect request/load observations reaching a supplied synthetic capacity ceiling. | 90% capacity / 180s |
| AVAIL-005 | Dependency availability cascade | Detect multiple fictional services becoming unavailable while sharing a declared dependency reference. | 3 services / 300s |

### INTEGRITY — Configuration and evidence integrity (5)

| Rule ID | Name | Proposed logic | Initial synthetic parameters |
|---|---|---|---|
| INTEGRITY-001 | Supplied digest mismatch | Detect a SHA-256 digest differing from a separately supplied expected digest for the same synthetic artifact reference. | Exact 64-hex digest comparison |
| INTEGRITY-002 | Configuration baseline drift | Detect a typed synthetic configuration profile differing from an explicitly supplied versioned baseline. | Exact allowlisted key/value comparison |
| INTEGRITY-003 | Audit sequence gap | Detect missing sequence numbers within a declared synthetic audit stream. | Gap size 1 or more |
| INTEGRITY-004 | Evidence-chain digest mismatch | Detect a broken SHA-256 link between adjacent synthetic evidence records. | Per-record previous-digest comparison |
| INTEGRITY-005 | Unexpected policy revision | Detect an observed synthetic policy revision outside an explicitly supplied permitted revision set. | Versioned allowlist |

### MON — Monitoring and telemetry quality (5)

| Rule ID | Name | Proposed logic | Initial synthetic parameters |
|---|---|---|---|
| MON-001 | Telemetry source gap | Detect a missing expected observation from a fictional telemetry source. | Configurable interval and grace period |
| MON-002 | Clock-skew anomaly | Detect event timestamps deviating from an explicitly supplied synthetic reference clock beyond a bounded tolerance. | 120 seconds |
| MON-003 | Telemetry ingestion lag | Detect excessive delay between synthetic observation and ingestion timestamps. | 300 seconds |
| MON-004 | Monitoring source reset churn | Detect repeated reset/reconnect state transitions for one fictional telemetry source. | 4 resets / 600s |
| MON-005 | Alert-volume storm | Detect an unusual volume of repeated synthetic alert fingerprints in a bounded window. | 20 repeated fingerprints / 300s |

## 3. Required event-contract design

Priority 3 needs a new versioned envelope with strict event-specific schemas. Candidate event families:
- `service_heartbeat_expected`, `service_heartbeat_observed`, `service_health_observed`, `resource_pressure_observed`, `service_restart_observed`, `dependency_health_observed`
- `service_latency_observed`, `request_outcome_observed`, `queue_depth_observed`, `capacity_observed`, `service_availability_observed`
- `artifact_digest_observed`, `configuration_profile_observed`, `audit_sequence_observed`, `evidence_digest_link_observed`, `policy_revision_observed`
- `telemetry_observation_expected`, `telemetry_clock_observed`, `telemetry_ingestion_observed`, `telemetry_source_state_observed`, `monitoring_alert_observed`

Contract requirements:
1. Exact event fields and exact integer contract version.
2. `simulated=true` and documented fictional service/source/artifact identifiers.
3. Canonical UTC timestamp semantics and bounded numeric values.
4. Explicit units for every measurement; no ambiguous percentages or time units.
5. Strict SHA-256 syntax and explicit separation of observed and expected digests.
6. Unique event IDs and explicit reference uniqueness/correlation rules.
7. No arbitrary command, path, hostname, IP, raw log, file content, config secret, or credential fields.

## 4. Acceptance gates

A Priority 3 batch is complete only after:
- Strict contract and parser tests, including malformed/extra-field and mixed-batch rejection.
- Positive, negative, threshold-boundary, timestamp-boundary, reordered-input, and cross-rule tests.
- Strict rule/alert metadata validation.
- Independent replay/evidence verification and additive persistence/reviewer support.
- Fixed-label positive/negative scenarios for every rule and combined cross-rule evaluation.
- Adversarial, compatibility, security, and bounded performance measurement.
- Full branch CI green and a final audit.

Priority 3 remains independent of Priority 1, Priority 2, and main until the user has pulled and tested locally.
