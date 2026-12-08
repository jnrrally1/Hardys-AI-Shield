# Priority 2 — Web application, API and data security rule catalogue

## Branch and compatibility boundary

- Branch: `additional-rules/priority-2-web-api-data`
- Base: original `main` commit `def29341fdcb4a569a70d84a182aacc1d88eed81`
- This branch is independent of Priority 1 and must not import or depend on its implementation.
- The original six-rule event contract, schema-v2 database, evidence-v1/v2, and existing evaluation behavior remain unchanged.
- Priority 2 will use a separately versioned, strict synthetic event contract named `web-api-data-event-v1`. It is not an extension of the existing v1 event parser and does not silently add event types to it.
- Findings are advisory indicators, not proof of exploitation or unauthorized disclosure.

## Safety and data minimization

All fixtures and tests must be fictional and offline. Never connect to, scan, probe, or test live University of Ghana/iEnabler systems. Do not collect or persist real request bodies, query strings, full URLs, cookies, authorization headers, credentials, API keys, access tokens, session tokens, IP addresses, student/staff records, or production telemetry.

The event contract must contain only allowlisted normalized values and synthetic references. For example, use route-template identifiers rather than raw paths; enumerated indicator codes rather than payload text; synthetic client/resource references rather than real identifiers; and bounded record-count buckets rather than row contents.

No network calls, automatic blocking, account actions, or production deployment are in scope.

## Proposed rules

### Web application

| Rule | Detection | Initial default | Limitation |
|---|---|---:|---|
| WEB-001 — traversal-indicator burst | Repeated normalized traversal indicator codes for one synthetic source within a rolling window | 3 indicators / 300 seconds | A normalized indicator is not proof that traversal succeeded |
| WEB-002 — injection-indicator burst | Repeated normalized injection indicator codes for one source, grouped by route template | 3 indicators / 300 seconds | No payload inspection or exploit confirmation; indicator categories only |
| WEB-003 — disallowed method/route attempts | Repeated requests where the synthetic route policy marks the method as disallowed | 3 attempts / 300 seconds | Depends on a supplied synthetic route-policy result |
| WEB-004 — HTTP error burst | High count of 4xx/5xx responses for one source and route template | 10 responses / 120 seconds | May reflect client errors or test activity, not an attack |

### API security

| Rule | Detection | Initial default | Limitation |
|---|---|---:|---|
| API-001 — endpoint enumeration | One synthetic API client touches many distinct route templates in a rolling window | 8 routes / 300 seconds | Route fan-out alone does not establish malicious intent |
| API-002 — repeated rate limiting | One synthetic API client receives repeated explicit rate-limit decisions | 5 limited decisions / 300 seconds | Detects the supplied rate-limit outcome; does not infer intent |
| API-003 — authorization-denial fan-out | One synthetic API client receives denied authorization decisions across many distinct route templates | 5 routes / 300 seconds | Denial is not proof that data was accessed |
| API-004 — failed API authentication burst | Repeated explicit failed-authentication outcomes for one synthetic API client | 5 failures / 300 seconds | No credentials or token values are accepted or stored |

### Data security

| Rule | Detection | Initial default | Limitation |
|---|---|---:|---|
| DATA-001 — bulk-read threshold | A synthetic actor reads above a configured record-count bucket for one data class in a bounded window | Configurable bucket / 300 seconds | Uses count buckets only; no record contents |
| DATA-002 — cross-account access attempts | Repeated denied access attempts where actor and resource-owner synthetic accounts differ | 3 attempts / 300 seconds | Denied attempts do not imply successful disclosure |
| DATA-003 — unusual export volume | Repeated or high-volume synthetic export outcomes for one actor/data class | Configurable count bucket / 600 seconds | Requires explicit synthetic export outcome and bounded volume |
| DATA-004 — role/data-class policy mismatch | An allowed or denied data access conflicts with an explicitly supplied synthetic role-to-data-class policy | Policy-driven | Policy is test input, not authenticated authority or a real access-control source |

Thresholds are configurable, validated positive bounded integers, and must be documented and tested at exact boundary values. Do not treat the proposed defaults as calibrated production thresholds.

## Event-contract design gate

Before implementing detectors, define and test an exact allowlisted contract. A proposed common envelope is:

- `event_id`: synthetic identifier only
- `event_version`: exact integer version
- `event_type`: one of the contract's fixed event types
- `timestamp`: canonical UTC timestamp
- `simulated`: literal `true`
- `simulated_source_id`: allowlisted synthetic source
- `actor_ref`: allowlisted fictional account or synthetic API-client reference

Event-specific fields should be minimal:

- Web request: `route_template_id`, `method`, `status_code`, `indicator_codes`, `method_policy_result`
- API request: `client_ref`, `route_template_id`, `authn_result`, `authz_result`, `rate_limit_result`
- Data access: `resource_owner_ref`, `data_class`, `operation`, `outcome`, `record_count_bucket`, `export_ref`, and a synthetic actor-role value where required

The final schema must use exact per-event field sets, enum allowlists, bounded integers, synthetic reference patterns, duplicate-ID rejection, strict UTC validation, and whole-batch rejection on any invalid event. Reject mixed versions and unknown fields. Do not accept arbitrary free-form payloads.

## Implementation sequence and acceptance gates

1. Finalize the event-contract design and threat/false-positive notes before writing detectors.
2. Implement WEB-001–004 in an isolated detector module with deterministic rolling-window semantics.
3. Implement API-001–004 in the same separately versioned contract, with distinct-client/route counting tests.
4. Implement DATA-001–004 with explicit policy inputs and count-bucket validation.
5. Add independent replay verification that does not import or call production detector functions.
6. Add a separate explicit-path evidence store and read-time verification adapter. Refuse existing files and the legacy default DB path; never migrate or modify existing databases.
7. Add fixed-label synthetic evaluation with at least one positive and one negative scenario per rule, then adversarial, boundary, cross-rule, and workload tests.

The branch must remain separate from `main` and Priority 1. Open a PR for review, but do not merge it. Merge/integration is a later, explicitly approved step after all priority branches have been locally tested by the user.
