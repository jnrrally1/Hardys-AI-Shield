# Priority 2 — Web application, API and data security catalogue

**Status:** All 30 catalogue rules implemented on an isolated branch; integration and final validation remain outstanding  
**Branch:** `additional-rules/priority-2-application-security`  
**Base:** Original `main` baseline `def29341fdcb4a569a70d84a182aacc1d88eed81`  
**Scope:** 30 candidate rules in three domains, implemented in batches of three  
**Data boundary:** Fictional synthetic events only

## WEB — Web application security

| ID | Candidate rule | Definition |
|---|---|---|
| WEB-001 | SQL injection indicator | Requests containing synthetic SQL-injection pattern indicators |
| WEB-002 | Cross-site scripting indicator | Requests containing synthetic cross-site-scripting pattern indicators |
| WEB-003 | Cross-site request forgery indicator | Suspicious request-origin and anti-CSRF validation-failure patterns |
| WEB-004 | Path traversal indicator | Attempts to access files outside documented permitted paths |
| WEB-005 | File inclusion indicator | Suspicious local or remote file-inclusion request patterns |
| WEB-006 | Command injection indicator | Requests containing synthetic command-injection pattern indicators |
| WEB-007 | Directory enumeration | Repeated probing of application path classes |
| WEB-008 | Sensitive endpoint probing | Repeated requests to restricted endpoint classes |
| WEB-009 | Suspicious HTTP method usage | Unexpected or disallowed HTTP methods for an endpoint class |
| WEB-010 | Malformed request anomaly | Abnormally malformed application-request metadata |

## API — API security

| ID | Candidate rule | Definition |
|---|---|---|
| API-001 | Excessive API requests | Abnormally high API request frequency |
| API-002 | API endpoint enumeration | Systematic discovery of API endpoint classes |
| API-003 | Unauthorized API access | Repeated API requests with denied authorization decisions |
| API-004 | API token misuse | Suspicious patterns involving synthetic token references |
| API-005 | API privilege violation | Requests exceeding the actor's documented synthetic permissions |
| API-006 | Parameter manipulation anomaly | Suspicious changes to allowlisted request-parameter metadata |
| API-007 | API response anomaly | Unusual API response-status or response-shape classifications |
| API-008 | API account switching | One simulated source accessing multiple fictional accounts through APIs |
| API-009 | API rate-limit violations | Repeated explicit rate-limit breaches |
| API-010 | API authentication bypass indicator | Requests that appear to bypass expected authentication controls |

## DATA — Data security

| ID | Candidate rule | Definition |
|---|---|---|
| DATA-001 | Excessive record access | Unusually high fictional record-access volume |
| DATA-002 | Bulk data extraction | Large-scale synthetic data retrieval |
| DATA-003 | Sensitive data access anomaly | Unusual access to allowlisted sensitive data categories |
| DATA-004 | Unusual download activity | Abnormal synthetic file-download patterns |
| DATA-005 | Repeated export activity | Excessive data-export operations |
| DATA-006 | Unauthorized data modification | Changes outside the actor's documented synthetic permissions |
| DATA-007 | Data deletion anomaly | Unusual synthetic data-deletion activity |
| DATA-008 | Unusual data access timing | Data access outside an explicitly supplied fictional time baseline |
| DATA-009 | Cross-account data access | Access to records belonging to unrelated fictional accounts |
| DATA-010 | Data access and export sequence | Suspicious data access followed by a related export operation |

## Implementation batches

Each batch contains three rules. Batches are kept in catalogue order:

1. WEB-001–WEB-003
2. WEB-004–WEB-006
3. WEB-007–WEB-009
4. WEB-010, API-001, API-002
5. API-003–API-005
6. API-006–API-008
7. API-009, API-010, DATA-001
8. DATA-002–DATA-004
9. DATA-005–DATA-007
10. DATA-008–DATA-010

## Implementation status

- Implemented with isolated detectors, strict alert validation, independent replay, and synthetic tests: WEB-001–010, API-001–010, DATA-001–010.
- All catalogue rules have isolated detector and replay implementations; evidence persistence, reviewer/dashboard integration, fixed-label evaluation, and final audit remain outstanding.
- Evidence persistence, reviewer/dashboard integration, full fixed-label evaluation, and final audit remain outstanding.

## Required design work before detector implementation

The existing v1 event contract cannot express web requests, API authorization context, or data-access lifecycle. Priority 2 therefore requires a separately versioned synthetic event contract before dependent detectors are written. Do not broaden the v1 parser or repurpose the v2 session/privilege event types.

The v3 contract uses bounded enums and synthetic correlation references for:
- Web request class, method, pattern classification, origin-validation outcome, and response classification
- API endpoint class, authentication/authorization decision, rate-limit decision, fictional account context, and synthetic token reference
- Data operation, record category, record-count bands, export/download correlation, permission outcome, fictional owner/actor account references, and explicit synthetic timing-baseline classifications

Do not accept or store raw request bodies, SQL strings, scripts, shell commands, file contents, full URLs, IP addresses, bearer tokens, cookies, credentials, student/staff records, or other personal data. Pattern indicators should be preclassified synthetic labels, not executable payloads.

## Non-goals and limitations

- This catalogue does not assert that any rule is implemented, tested, or effective.
- Thresholds, time windows, severities, overlap handling, event schemas, and replay semantics must be justified per rule before implementation.
- Alerts must remain advisory indicators, not proof of exploitation, unauthorized access, or data theft.
- No live University of Ghana/iEnabler connection, real telemetry, external service, automated blocking, or production deployment is in scope.
