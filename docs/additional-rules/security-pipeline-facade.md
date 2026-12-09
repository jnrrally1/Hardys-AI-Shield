# Additional security pipeline facade

Module: app/additional_security_pipeline.py  
Public entry point: run_additional_security_pipeline(events_by_contract, ...)

## Stage order

1. **Detect:** route each non-empty v1, v2, v3 or v4 batch through detect_additional_rules; v2 requires its existing explicit fictional baseline.
2. **Deduplicate/overlap:** envelope validated detector alerts with their contract labels and call aggregate_overlapping_alerts. If no detector alerts were emitted, overlap_result is null.
3. **Correlate:** pass the original event batches to correlate_cross_contract_events, which independently revalidates them. Empty input returns no correlation incidents.
4. **Triage:** flatten the original unique alert payloads retained by the overlap output, then pass those deduplicated alerts to build_additional_triage_rows; exact duplicate observations are counted by overlap and do not create duplicate triage rows.

## Result

The result uses the facade-only additional-security-pipeline-v1 output and includes the ordered stages, alerts by contract, combined alerts, overlap incidents, correlation incidents, triage rows and counts. All returned incidents remain advisory.

## Boundaries

- Event and alert contracts v1-v4 are unchanged.
- Existing dispatcher, overlap, correlation and triage module APIs are called without mutation.
- No SQLite dependency or persistence call is used.
- The facade does not block, lock, suspend or modify accounts.
- Only synthetic event batches are supported; this is not a live UG/iEnabler connector.