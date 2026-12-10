# Priority 2 — Batch 5 implementation: API-003–API-005

- **API-003 Unauthorized API access:** one aggregate advisory finding per fictional account/simulated-source pair when at least five API requests receive explicit denied authorization decisions within an inclusive 300-second window. Denied attempts do not establish successful access.
- **API-004 API token-reference reuse:** one advisory finding when a synthetic token reference appears across at least two fictional accounts or at least three simulated sources within an inclusive 3,600-second window. The reference is a synthetic correlation label, not a credential, proof of token ownership, or evidence of theft.
- **API-005 API privilege violation:** one advisory finding per request where the actor role is outside the version-1 synthetic role-to-endpoint allowlist. The event's explicit authorization decision is retained in the finding; a denied request is an attempt, while an allowed mismatch is a policy inconsistency indicator. Neither proves real-world privilege escalation or data access.

The role policy is an explicit fictional test baseline, not an authenticated authority or a representation of actual University of Ghana permissions. All three rules use only v3 categorical values and synthetic references. No credentials, API keys, real tokens, payloads, URLs, or network data are collected.

The versioned alert contract and independent replay verifier now cover WEB-001–WEB-010 and API-001–API-005. Persistence and dashboard integration remain outstanding.
