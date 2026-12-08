# Event Contract v2 — Priority 1 Design

**Status:** Design baseline for review; implementation must remain separate from v1  
**Branch:** `additional-rules/priority-1-core-security`  
**Data:** Fictional synthetic events only  
**Compatibility:** `app.log_parser` and the six-field v1 contract remain unchanged

## 1. Design goals

1. Add enough structured context for SESSION-001–003 and PRIV-001–003 without overloading v1.
2. Reject unknown fields, missing fields, invalid event/type combinations, malformed timestamps, duplicate event IDs, and non-synthetic input.
3. Use only documented fictional account/source/session/request/resource identifiers.
4. Make event ordering explicit and deterministic; never infer causation from temporal proximity alone.
5. Keep session references synthetic identifiers, never cookies, bearer tokens, session cookies, or real session IDs.
6. Keep role and resource values from small allowlists. Do not accept arbitrary free-form payloads.
7. Keep v1 parsing and persisted v2/v3/v4 evidence semantics unchanged. A v2 event must be explicitly routed through the new parser.

## 2. Versioned envelope

Every v2 event has exactly these common fields plus the exact event-specific fields listed below:

| Field | Type / constraint |
|---|---|
| `event_id` | Existing canonical synthetic event ID format: `SIM-[32 lowercase hex]-[4 digits]`; unique within batch |
| `event_version` | Exact integer `2` (booleans rejected) |
| `event_type` | One of the eight event types below |
| `username` | Existing allowlisted fictional account `fictional_user_01` … `fictional_user_05` |
| `simulated_source_id` | Existing allowlisted `sim_src_01` … `sim_src_03` |
| `timestamp` | Canonical UTC `YYYY-MM-DDTHH:MM:SSZ` |
| `simulated` | Exact boolean `true` |

The v2 parser must require exact key equality for each event type. It must not silently strip or ignore fields.

## 3. Event-specific schemas

| Event type | Required additional fields | Semantics |
|---|---|---|
| `session_created` | `session_ref` | A synthetic session became active for `username`. |
| `session_terminated` | `session_ref` | The referenced synthetic session was explicitly terminated. |
| `session_expired` | `session_ref` | The referenced synthetic session reached its recorded expiry. |
| `session_activity` | `session_ref` | A synthetic activity was recorded against that session. |
| `role_change_attempted` | `request_ref`, `actor_username`, `target_username`, `role_before`, `role_requested`, `authorization_decision` | An attempted role change; decision is `allowed` or `denied`. A denied attempt is not a successful role change. |
| `role_changed` | `change_ref`, `actor_username`, `target_username`, `role_before`, `role_after` | A role-change event recorded as completed. It is not by itself proof that the change was authorized. |
| `resource_accessed` | `change_ref`, `resource_class`, `authorization_decision` | Access to an allowlisted synthetic resource class; decision is `allowed` or `denied`. |
| `privileged_action` | `action_code`, `actor_role`, `baseline_version` | A privileged action classified by a small action allowlist and explicit role context. |

### 3.1 Bounded identifier and value allowlists

- `session_ref`: `SIMSESSION-[a-z0-9]{8,32}`
- `request_ref`, `change_ref`: `SIMREF-[a-z0-9]{8,32}`
- `actor_username`, `target_username`: the same five fictional usernames as `username`
- Roles: `student`, `staff`, `support`, `administrator`
- Resource classes: `profile`, `enrolment`, `results`, `finance`, `admin_console`
- Privileged action codes: `role_assignment`, `permission_update`, `account_unlock`, `configuration_read`
- `baseline_version`: exact integer 1; future baselines require an explicit contract update

No raw URL, request body, SQL, free-form resource path, IP address, credential, token, cookie, or personal data is accepted.

## 4. Cross-event relationship rules

- Session events are related only by exact `session_ref` and `username`. A session reference cannot be reused across accounts in one batch.
- `session_terminated` and `session_expired` must not both be treated as separate active-session endings for the same session unless their timestamps and explicit sequence support that interpretation.
- `session_activity` is anomalous under SESSION-002 only when its timestamp is strictly later than the matching `session_expired` event. Same-timestamp ordering is not inferred.
- SESSION-001 counts sessions created and not yet terminated/expired at each event timestamp; an unmatched end event is invalid for replay, not silently ignored.
- SESSION-003 measures create/terminate churn within a configured window; it must not label a high session count alone as malicious.
- PRIV-001 uses `role_change_attempted.authorization_decision == denied`; it does not report privilege escalation.
- PRIV-002 requires a matching `change_ref`, target account, and allowed `resource_accessed` event after the `role_changed` event. It reports a sequence only, not causation or authorization failure.
- PRIV-003 compares `privileged_action` against a supplied versioned synthetic role/action baseline. Missing or mismatched baseline context produces an unverifiable result, not an alert.

## 5. Batch and temporal validation

- A batch contains only one event contract version. Mixed v1/v2 batches are rejected.
- Duplicate `event_id` values and duplicate event-specific references are rejected where uniqueness is required.
- Timestamps are UTC, second precision, and compared as instants. Input list order never overrides timestamp order.
- Exact timestamp ties are not treated as “before” or “after”; sequence detectors require strict temporal ordering.
- Configurable thresholds and windows must use exact integers, be positive, and have documented upper bounds.
- Parser errors must not echo submitted values.

## 6. Routing and compatibility

- Keep `normalize_event(s)` for v1 unchanged.
- Add a distinct `normalize_v2_event(s)` API and a version dispatcher that first validates the version and then calls exactly one parser.
- Do not broaden v1's `VALID_EVENT_TYPES`.
- Do not send v2 events into schema-v2 storage or the existing six-rule evidence verifier.
- V2 detections require a separately versioned alert/evidence contract and independently implemented replay verifier before persistence or verified display.
- Existing schema-v2, schema-v3, schema-v4 databases and evidence contracts remain untouched.

## 7. Acceptance tests required before session/privilege detectors

- Positive and negative case for every event type.
- Exact field-set enforcement, unknown field rejection, missing field rejection.
- Invalid enum, malformed identifier, wrong account/source, boolean-as-integer, invalid timestamp, and non-synthetic rejection.
- Mixed-version and duplicate-ID rejection.
- Session reference/account mismatch and unmatched lifecycle transition rejection.
- Strict timestamp ordering and same-timestamp ambiguity tests.
- Input-order determinism.
- v1 regression suite unchanged and green.
- No persistence, default database path, network, or live system access in parser tests.

## 8. Explicit non-goals

This contract does not authenticate event provenance, establish that an event came from a real identity provider, prove malicious intent, or make the system production-ready. Synthetic identifiers are test correlation keys only. Alerts remain advisory.
