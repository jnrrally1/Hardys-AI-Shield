# Priority 2 — Batch 2 implementation: WEB-004–WEB-006

- **WEB-004 Path traversal indicator:** one medium advisory finding per v3 web request whose preclassified `pattern_codes` contains `path_traversal`.
- **WEB-005 File inclusion indicator:** one medium advisory finding per request preclassified with `file_inclusion`.
- **WEB-006 Command injection indicator:** one medium advisory finding per request preclassified with `command_injection`.

The detectors consume only categorical synthetic labels. They do not construct, parse, execute, store, or reproduce file paths, file contents, commands, payloads, or request bodies. A pattern code is an indicator, not proof that a file was read, included, or a command was executed.

The independent Priority 2 replay verifier now checks WEB-001–WEB-006 by re-evaluating the supplied v3 event labels without importing or calling the production detector module. All findings remain advisory and are not yet connected to persistence or dashboard integration.
