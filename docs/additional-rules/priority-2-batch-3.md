# Priority 2 — Batch 3 implementation: WEB-007–WEB-009

- **WEB-007 Directory-enumeration indicator:** one advisory finding per web request preclassified with an `unusual` or `nonexistent` path class. This is a single-request indicator, not proof of directory enumeration.
- **WEB-008 Sensitive-endpoint probing indicator:** one advisory finding when a request is preclassified as `restricted` and targets one of the synthetic sensitive endpoint classes (`admin_console`, `finance`, `upload`, or `download`). It does not establish successful access.
- **WEB-009 Suspicious HTTP-method indicator:** one advisory finding when the method falls outside the documented synthetic endpoint-method policy version 1. The policy is a local test baseline, not a real University of Ghana route policy or authenticated authority.

The three rules inspect only categorical v3 metadata. They do not access URLs, endpoints, network services, or request payloads. The independent replay verifier and versioned alert contract now cover WEB-001–WEB-009 without importing or calling the production detector module. Persistence and dashboard integration remain outstanding.
