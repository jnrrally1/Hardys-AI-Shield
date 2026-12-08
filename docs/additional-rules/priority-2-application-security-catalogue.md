# Priority 2 — Application Security Additional Rule Catalogue

## Scope

This isolated branch covers web application, API, and data-access detections. It is based on the same preserved main baseline as the other priority branches. It must not modify the existing six rule IDs or their evidence contracts.

The current event contract contains only authentication/account events. Therefore the following rules are catalogue candidates and require a versioned, strictly validated synthetic application-telemetry contract before implementation. They must not be implemented by searching arbitrary free-text fields or inventing request details.

## Web application rules

| ID | Rule | Required synthetic event facts |
|---|---|---|
| WEB-001 | SQL injection indicator | Normalized request security finding, detector signature ID, endpoint category, timestamp |
| WEB-002 | Cross-site scripting indicator | Normalized request security finding and context-specific finding category |
| WEB-003 | CSRF validation failure cluster | CSRF validation outcome, request origin category, endpoint category |
| WEB-004 | Path traversal indicator | Normalized path-validation finding; no raw sensitive filesystem paths |
| WEB-005 | File inclusion indicator | File-resolution security finding category |
| WEB-006 | Command-injection indicator | Normalized command-input security finding; never execute submitted content |
| WEB-007 | Directory/route enumeration | Endpoint category, response class, request sequence and bounded time window |
| WEB-008 | Sensitive endpoint probing | Endpoint sensitivity class, authorization result, request sequence |
| WEB-009 | Disallowed HTTP method pattern | Method category, endpoint policy class, policy outcome |
| WEB-010 | Malformed request anomaly | Parser rejection category, endpoint category, bounded event sequence |

These rules identify logged indicators or policy failures. They do not establish that an exploit succeeded. Avoid storing raw request bodies, credentials, tokens, cookies, or personal data.

## API security rules

| ID | Rule | Required synthetic event facts |
|---|---|---|
| API-001 | Excessive API request rate | Pseudonymous client, route category, request timestamp |
| API-002 | API endpoint enumeration | Route category sequence, response class, pseudonymous client |
| API-003 | Repeated unauthorized API access | Authorization outcome, route category, client reference |
| API-004 | API credential-use anomaly | Credential class pseudonym, validation outcome; no token values |
| API-005 | API privilege-boundary violation | Required/granted permission class and authorization decision |
| API-006 | Parameter-policy violation | Typed parameter-policy finding code; no arbitrary raw parameter values |
| API-007 | API response anomaly | Bounded response class/status category and baseline version |
| API-008 | Cross-account API access pattern | Actor and target pseudonymous account references, authorization outcome |
| API-009 | API rate-limit breach | Rate-limit policy ID, observed request count and window |
| API-010 | Authentication-control bypass indicator | Explicit gateway/authentication decision telemetry and route category |

## Data security rules

| ID | Rule | Required synthetic event facts |
|---|---|---|
| DATA-001 | Excessive record access | Pseudonymous actor, record category, count, time window |
| DATA-002 | Bulk data retrieval | Export/query operation category, bounded record count and window |
| DATA-003 | Sensitive-data access anomaly | Data sensitivity class, actor, baseline reference |
| DATA-004 | Unusual download activity | File category, bounded size class, actor and timestamp |
| DATA-005 | Repeated export activity | Export operation ID, dataset category, actor and time window |
| DATA-006 | Unauthorized data modification | Resource category and authorization outcome |
| DATA-007 | Data deletion anomaly | Deletion operation category, bounded count and actor |
| DATA-008 | Unusual data-access timing | Access timestamp and independently versioned fictional baseline |
| DATA-009 | Cross-account data access | Actor/target pseudonymous references and authorization decision |
| DATA-010 | Data-access-to-export sequence | Linked pseudonymous operation references and ordered access/export events |

## Event-contract and evidence requirements

A future application telemetry contract must:
- Be versioned separately from the existing six-field authentication event contract.
- Use enumerated endpoint, route, method, data, response, and finding categories rather than arbitrary unbounded strings.
- Use fictional pseudonymous identifiers only.
- Reject unknown fields, duplicate event IDs, malformed timestamps, oversized batches, and invalid enum values.
- Exclude raw request/response bodies, cookies, authorization headers, tokens, passwords, IP addresses, and real personal data.
- Specify event ordering, clock assumptions, deduplication, and maximum window/batch bounds.
- Preserve the existing parser and all existing evidence/database schemas unchanged.

Every rule requires independent positive/negative/boundary/adversarial tests and a versioned replay contract that binds exact event snapshots, configuration, and baseline inputs. A signature/pattern match is an indicator, not proof of successful exploitation or malicious intent.

## Delivery gate

Do not implement this branch's detectors until the event schema and source semantics are specified, independently reviewed, and tested. After that, implement in small batches with labelled synthetic scenarios, branch CI, and compatibility tests against the unchanged Priority 1 and existing six-rule contracts.

## Safety

Offline and synthetic only. Never test live UG/iEnabler systems, real endpoints, or third-party services. No exploit payload execution, scanning, probing, or production integration.
