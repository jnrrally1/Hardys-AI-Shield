# Priority 4 — ingestion and classification design

**Branch:** `additional-rules/priority-4-ingestion-classification`  
**Base:** `integration/additional-security-priorities`  
**Status:** bounded synthetic sample extractor and classifier implemented; production source adapter is not implemented.

## Objective

Close the gap between sanitized request observations and Priority 2 WEB
indicators. The previous WEB rules consumed preassigned `pattern_codes`.
This branch adds a bounded synthetic feature extractor and deterministic
classifier to demonstrate the missing classification step without connecting
to real application logs.

## Data flow

1. `app/synthetic_request_feature_extractor.py` accepts a bounded, printable,
   explicitly synthetic request sample and allowlisted fictional account/source
   metadata.
2. The extractor derives neutral structural feature observations in memory.
   The submitted sample is not persisted or included in the output event.
3. `app/request_classifier.py` validates exact metadata and allowlisted
   feature codes, then maps observations to Priority 2 v3 `pattern_codes`.
4. The classifier emits a normalized `web_request_observed` event conforming
   to event contract v3.
5. Existing Priority 2 WEB detectors can consume the event unchanged.

## Allowlisted feature observations

- `quote_delimiter_observed`
- `boolean_operator_pair_observed`
- `script_tag_context_observed`
- `event_handler_attribute_observed`
- `parent_directory_segment_observed`
- `include_target_shape_observed`
- `shell_control_operator_observed`
- `shell_substitution_shape_observed`
- `invalid_percent_encoding_observed`

SQL injection requires quote-delimiter and boolean-operator observations.
Command injection requires shell-control and shell-substitution observations.
Other indicators are mapped from their corresponding structural observations.
These are deliberately simple heuristics for synthetic fixtures, not proof of
exploitation.

## Input and privacy boundary

- Exact record fields only; unexpected fields are rejected.
- `simulated` must be exactly `True`.
- Account and source identifiers must belong to existing fictional allowlists.
- The sample must be printable ASCII and no longer than 512 characters.
- The sample is handled in memory only and omitted from the emitted event.
- No database, filesystem, network, logging, or external service is used by
  this component.

## Explicit limitations

- This is not a parser for arbitrary raw log lines, production request payloads,
  or server telemetry.
- It does not accept real logs, headers, cookies, tokens, IP addresses,
  credentials, personal records, or live iEnabler traffic.
- The extractor's heuristics can generate false positives and false negatives.
  Representative authorized data has not been evaluated.
- A production source adapter would require explicit authorization, a privacy
  and data-minimization review, source-specific parsing, redaction, and
  independent validation before it could be considered.
- Feature codes are heuristic outputs, not signatures, authenticated evidence,
  trusted provenance, or proof of malicious intent.

## Validation

Tests cover clean input, positive and negative classification, simultaneous
indicators, downstream WEB-001 integration, malformed metadata, unexpected
fields, duplicate identifiers, deterministic ordering, sample non-disclosure,
synthetic identity enforcement, and input bounds.

The existing v1-v4 contracts, detectors, evidence stores, schema-v2 database,
dashboard, and integration facade are not modified by this branch. Findings
remain advisory; no blocking or automated remediation is introduced.
