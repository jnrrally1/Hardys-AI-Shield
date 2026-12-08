# Priority 4 — ingestion and classification design

**Branch:** `additional-rules/priority-4-ingestion-classification`  
**Base:** `integration/additional-security-priorities`  
**Status:** bounded synthetic sample extractor and classifier implemented; production source adapter is not implemented.

## Objective

Close the gap between sanitized request observations and Priority 2 WEB
indicators. Previously WEB-001, WEB-002, WEB-004, WEB-005 and WEB-006 only
consumed `pattern_codes` that had already been assigned. This branch adds a
deterministic classifier that derives those codes from an explicit allowlist
of lower-level structural feature observations.

## Data flow

1. An input adapter (future work) parses an approved source into categorical
   feature observations without retaining request contents.
2. `app/request_classifier.py` validates the exact feature-record shape and
   maps those observations to v3 `pattern_codes`.
3. The classifier emits a strict Priority 2 v3 `web_request_observed` event.
4. Existing Priority 2 detectors consume the resulting event unchanged.

## Current allowlisted feature observations

- `quote_delimiter_observed`
- `boolean_operator_pair_observed`
- `script_tag_context_observed`
- `event_handler_attribute_observed`
- `parent_directory_segment_observed`
- `include_target_shape_observed`
- `shell_control_operator_observed`
- `shell_substitution_shape_observed`
- `invalid_percent_encoding_observed`

SQL injection and command injection require two complementary structural
observations to reduce single-feature false positives. Other pattern codes
require their corresponding structural observation. These are heuristic
synthetic indicators, not proof of exploitation.

## Explicit limitations

- This is not a parser for arbitrary raw log lines or request payloads.
- No URL, path string, query string, header, cookie, token, IP address, user
  supplied body, credential, or personal record is accepted or stored.
- The upstream feature extractor is not yet implemented. The classifier
  therefore closes the pattern-label mapping gap, but does not claim to solve
  source-log parsing or establish that a feature was observed correctly.
- Feature codes are untrusted parser outputs. They are not signatures,
  authenticated evidence, or proof of malicious intent.
- No live University of Ghana/iEnabler system or log source is accessed.
- The classifier is deterministic and uses no wall clock, randomness,
  network access, database, or external dependency.

## Validation plan

Tests cover clean input, positive and negative classification, conservative
multi-feature thresholds, malformed metadata, unexpected raw-content fields,
duplicate identifiers, deterministic ordering, and exact allowlisting.

The existing v1-v4 contracts, detectors, evidence stores, schema-v2 database,
dashboard, and integration facade are not modified by this branch.
