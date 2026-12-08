# Priority 2 — Web/API/data synthetic event contract v1

## Contract identity

- Contract identifier: `web-api-data-event-v1`
- Event version field: `event_version`, exact integer `1` (booleans are invalid)
- This is a standalone parser and contract. It must not import, modify, or extend `app.log_parser`, Priority 1 parsers, or the original six-rule event allowlist.
- Only fictional, synthetic, offline events are valid.

## Common envelope

Every event has these exact common fields:

| Field | Type and validation |
|---|---|
| `event_id` | String matching `SIM-[0-9a-f]{32}-[0-9]{4}`; unique within the batch |
| `event_version` | Exact integer `1`; reject booleans and all other values |
| `event_type` | One of the four exact values below |
| `timestamp` | Canonical UTC seconds: `YYYY-MM-DDTHH:MM:SSZ`; parse and reject invalid calendar values |
| `simulated` | Literal boolean `true` |
| `simulated_source_id` | One of `sim_src_01`, `sim_src_02`, `sim_src_03` |

Each event type has an exact field set: common fields plus only the listed event-specific fields. Reject missing fields, unknown fields, wrong types, duplicate event IDs, invalid enum values, and the entire batch if any event is invalid. Accept a non-empty list/tuple only. Never coerce values.

## Event types and exact event-specific fields

### `web_request_observed`

| Field | Exact validation |
|---|---|
| `actor_ref` | One of `SIMUSER-01` through `SIMUSER-05` |
| `route_template_id` | One of `route_login`, `route_profile`, `route_results`, `route_registration`, `route_records`, `route_export`, `route_admin`, `route_dashboard`, `route_course`, `route_notifications`, `route_search`, `route_documents` |
| `method` | `GET`, `POST`, `PUT`, `PATCH`, or `DELETE` |
| `status_code` | Exact integer 100–599; booleans invalid |
| `indicator_codes` | List of 0–4 unique values from `traversal_marker`, `sql_injection_marker`, `script_injection_marker`, `malformed_encoding_marker`; no free-form text |
| `method_policy_result` | `allowed` or `disallowed` |

### `api_request_observed`

| Field | Exact validation |
|---|---|
| `client_ref` | One of `SIMCLIENT-01` through `SIMCLIENT-05` |
| `route_template_id` | Same fixed route-template allowlist as web requests |
| `method` | Same fixed HTTP method allowlist |
| `status_code` | Exact integer 100–599; booleans invalid |
| `authn_result` | `success` or `failed` |
| `authz_result` | `allowed`, `denied`, or `not_applicable` |
| `rate_limit_result` | `allowed`, `limited`, or `not_applicable` |

Cross-field consistency: failed authentication requires both authorization and rate-limit results to be `not_applicable`. Successful authentication requires a concrete authorization result. A rate-limit result of `limited` must not be paired with `authz_result=allowed`. These are synthetic recorded decisions, not inferred outcomes.

### `data_access_observed`

| Field | Exact validation |
|---|---|
| `actor_ref` | One of `SIMUSER-01` through `SIMUSER-05` |
| `actor_role` | `student`, `staff`, `support`, or `administrator` |
| `resource_owner_ref` | One of `SIMUSER-01` through `SIMUSER-05` |
| `data_class` | `profile`, `academic_record`, `result_record`, `registration_record`, or `aggregate_report` |
| `operation` | `read` or `write` |
| `outcome` | `allowed` or `denied` |
| `record_count_bucket` | One of exact integers `1`, `10`, `100`, `1000`, `10000`; booleans invalid |

### `data_export_observed`

| Field | Exact validation |
|---|---|
| `actor_ref` | One of `SIMUSER-01` through `SIMUSER-05` |
| `actor_role` | `student`, `staff`, `support`, or `administrator` |
| `data_class` | Same fixed data-class allowlist as data access |
| `export_ref` | Synthetic reference matching `SIMEXPORT-[0-9]{4}` |
| `outcome` | `allowed` or `denied` |
| `record_count_bucket` | One of exact integers `1`, `10`, `100`, `1000`, `10000`; booleans invalid |

## Rule-to-event mapping

| Rule | Event type | Evidence used |
|---|---|---|
| WEB-001 | `web_request_observed` | `traversal_marker` counts grouped by simulated source |
| WEB-002 | `web_request_observed` | `sql_injection_marker` and `script_injection_marker` grouped by source and route |
| WEB-003 | `web_request_observed` | Explicit `method_policy_result=disallowed` |
| WEB-004 | `web_request_observed` | Explicit 4xx/5xx status codes grouped by source and route |
| API-001 | `api_request_observed` | Distinct route templates per synthetic client |
| API-002 | `api_request_observed` | Explicit `rate_limit_result=limited` |
| API-003 | `api_request_observed` | Distinct route templates with `authz_result=denied` |
| API-004 | `api_request_observed` | Explicit `authn_result=failed` |
| DATA-001 | `data_access_observed` | Allowed reads and bounded record-count buckets per actor/data class |
| DATA-002 | `data_access_observed` | Denied reads where actor and resource owner differ |
| DATA-003 | `data_export_observed` | Explicit export outcomes and bounded record-count buckets |
| DATA-004 | `data_access_observed` | Allowed access checked against an explicit synthetic role/data-class allowlist |

## Explicit non-goals

- No raw HTTP paths, query strings, request bodies, payloads, cookies, headers, tokens, passwords, API keys, IP addresses, or network metadata.
- No real user, student, staff, account, session, resource, or client identifiers.
- No network clients, scanners, fuzzers, exploit payload generation, or live target tests.
- No claims that a marker proves an exploit, that an alert proves data disclosure, or that a synthetic policy is an authenticated source of authority.
- No automatic blocking, account changes, or production integrations.

## Validation and test requirements

Before detector implementation, build contract-only tests for every valid event type and every rejection category. Include booleans supplied where integers are expected, missing/extra fields, malformed UTC values, unknown enums, invalid synthetic references, duplicate IDs, mixed or unsupported versions, cross-field API inconsistencies, invalid bucket values, and invalid late events that must reject the whole batch. Tests must use in-memory objects or temporary files only and must not open the legacy default database.
