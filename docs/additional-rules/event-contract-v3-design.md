# Priority 2 — Event contract v3 design baseline

**Status:** Implemented baseline; WEB-001–WEB-006 are implemented, with later batches pending  
**Branch:** `additional-rules/priority-2-application-security`  
**Compatibility:** Existing v1 and v2 parsers, dispatch, storage, and evidence contracts remain unchanged  
**Data:** Fictional synthetic events only

## 1. Design goals

1. Support all WEB-001–010, API-001–010, and DATA-001–010 candidates with a small, bounded event vocabulary.
2. Avoid storing raw requests, payloads, tokens, URLs, files, records, or personal data.
3. Use only exact allowlists, synthetic references, integer counts, categorical pattern codes, and canonical UTC timestamps.
4. Keep web, API, and data events explicitly versioned and independently replay-verifiable.
5. Reject mixed versions, duplicate event IDs, duplicate unique references, unknown fields, invalid enums, malformed timestamps, and non-synthetic input.
6. Make strict timestamp ordering and correlation semantics explicit. Temporal proximity alone is never proof of causation.

## 2. Common v3 envelope

Every v3 event contains exactly these common fields plus the exact event-specific fields:

| Field | Constraint |
|---|---|
| `event_id` | Existing canonical synthetic event ID format; unique in batch |
| `event_version` | Exact integer `3`; booleans rejected |
| `event_type` | One of the four event types below |
| `username` | Fictional actor account from the existing five-account allowlist |
| `simulated_source_id` | Existing `sim_src_01`–`sim_src_03` allowlist |
| `timestamp` | Canonical UTC `YYYY-MM-DDTHH:MM:SSZ` |
| `simulated` | Exact boolean `true` |

## 3. Event-specific shapes

### 3.1 `web_request_observed`

Required additional fields:
- `request_ref`: synthetic `SIMREF-` correlation identifier
- `endpoint_class`: allowlisted endpoint category, not a URL or route
- `http_method`: allowlisted method classification
- `path_class`: `known`, `unusual`, `restricted`, or `nonexistent`
- `pattern_codes`: unique list from `sqli`, `xss`, `csrf`, `path_traversal`, `file_inclusion`, `command_injection`, `malformed`
- `origin_class`: `same_site`, `cross_site`, `missing`, or `unknown`
- `csrf_decision`: `passed`, `failed`, `missing`, or `not_applicable`
- `request_shape`: `well_formed` or `malformed`
- `response_class`: `success`, `denied`, `not_found`, `client_error`, `server_error`, or `unexpected`

This supports pattern indicators, origin/CSRF outcomes, path probing, restricted endpoint probing, method anomalies, and malformed-request classifications without retaining request content.

### 3.2 `api_request_observed`

Required additional fields:
- `request_ref`: synthetic request correlation identifier
- `endpoint_class`: allowlisted API endpoint category
- `token_ref`: synthetic `SIMTOKEN-` reference only; never a credential or bearer token
- `target_username`: fictional account context the API request addresses
- `actor_role`: one of `student`, `staff`, `support`, `administrator`
- `authentication_decision`: `valid`, `missing`, `invalid`, or `not_required`
- `authorization_decision`: `allowed` or `denied`
- `rate_limit_decision`: `within_limit` or `limited`
- `parameter_profile`: `expected`, `modified`, `unexpected`, or `malformed`
- `response_class`: `success`, `denied`, `not_found`, `client_error`, `server_error`, `empty`, or `unexpected_shape`

This supports request-rate analysis, endpoint enumeration, denied access, synthetic token-reference reuse, privilege violations, parameter-profile changes, response anomalies, account switching, rate-limit breaches, and suspicious authentication/authorization combinations.

### 3.3 `data_access_observed`

Required additional fields:
- `operation_ref`: unique synthetic operation reference
- `data_flow_ref`: synthetic correlation reference for a related access/export sequence
- `operation_type`: `read`, `update`, `delete`, or `download`
- `record_category`: allowlisted category such as `profile`, `enrolment`, `results`, `finance`, or `identity`
- `record_count`: exact integer from 0 through 10,000; synthetic count only
- `owner_username`: fictional owner account for the referenced records
- `authorization_decision`: `allowed` or `denied`
- `sensitivity`: `normal`, `sensitive`, or `restricted`

### 3.4 `data_export_observed`

Required additional fields:
- `operation_ref`: unique synthetic operation reference
- `data_flow_ref`: synthetic correlation reference matching a related access operation
- `export_ref`: unique synthetic export reference
- `record_category`: same bounded category allowlist as data access
- `record_count`: exact integer from 0 through 10,000
- `owner_username`: fictional owner account
- `authorization_decision`: `allowed` or `denied`
- `export_format`: `csv`, `pdf`, `archive`, or `other`

## 4. Relationship and replay rules

- `request_ref` is unique per observed request; no raw request is retained.
- `token_ref` is a synthetic correlation key and may repeat to test reuse patterns; it is not proof of token ownership or validity.
- `operation_ref` and `export_ref` are unique; `data_flow_ref` intentionally links related operations.
- Cross-account access is identified by actor `username` differing from `owner_username`; this is a synthetic relationship indicator, not proof of unauthorized access.
- DATA-010 requires a matching `data_flow_ref` and export strictly later than the access event. Equal timestamps are ambiguous.
- WEB/API pattern and response classes are preclassified labels; the detector must not execute, evaluate, or store the underlying payload.
- API authentication bypass indicators require a suspicious combination of authentication and authorization outcomes, not a single missing-authentication event.
- All thresholds, rolling windows, baselines, and severity levels must be separately versioned and bounded.

## 5. Rule-to-event mapping

| Rules | Required event evidence |
|---|---|
| WEB-001–WEB-006 | `web_request_observed.pattern_codes` |
| WEB-007–WEB-008 | `path_class`, `endpoint_class`, source and time sequence |
| WEB-009 | `http_method` and endpoint-class policy |
| WEB-010 | `request_shape` and `response_class` |
| API-001–API-003 | API request frequency, endpoint classes, and authorization outcomes |
| API-004 | Synthetic `token_ref` patterns across actor/source/account contexts |
| API-005 | Actor role, target account, endpoint class, and authorization decision |
| API-006–API-007 | Parameter profile and response classification |
| API-008 | One simulated source and multiple target accounts |
| API-009–API-010 | Explicit rate-limit and authentication/authorization decisions |
| DATA-001–DATA-008 | Data operation, record-count band, category, sensitivity, decision, and timestamp |
| DATA-009 | Actor account versus fictional record-owner account |
| DATA-010 | Strictly ordered `data_flow_ref` access/export sequence |

## 6. Acceptance tests required before detectors

- Exact fields and event-type schemas for all four event types
- Allowlist, type, range, timestamp, reference, and synthetic-only validation
- Duplicate IDs, unique-reference rules, and mixed v1/v2/v3 batch rejection
- Strict time boundaries, equal timestamp ambiguity, input-order determinism
- Account-owner mismatch and request/operation correlation validation
- V1/v2 regression suite unchanged and green
- No database writes, default path access, network calls, or live system access in parser tests

## 7. Explicit non-goals

This contract cannot authenticate a request, token, event source, account owner, or authorization decision. It does not prove exploitation, data theft, or malicious intent. All alerts remain advisory and synthetic.
