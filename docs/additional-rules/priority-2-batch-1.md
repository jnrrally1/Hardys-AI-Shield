# Priority 2 — Batch 1 implementation: WEB-001–WEB-003

- **WEB-001 SQL injection indicator:** one medium advisory finding per v3 web request whose preclassified `pattern_codes` contains `sqli`.
- **WEB-002 Cross-site scripting indicator:** one medium advisory finding per request preclassified with `xss`.
- **WEB-003 Cross-site request forgery indicator:** one medium advisory finding only when origin is `cross_site` or `missing` and the CSRF validation decision is `failed` or `missing`.

The detectors inspect categorical synthetic metadata only. They do not parse, execute, store, or reproduce SQL, scripts, commands, URLs, or request bodies. A pattern code is an indicator, not proof of exploitation or execution.

The first-batch alert contract fixes the event-level envelope. The independent replay verifier re-computes all three rule outcomes from the complete v3 batch without importing the detector module. These findings remain isolated from persistence and dashboard integration until the Priority 2 store and review pipeline are built.
