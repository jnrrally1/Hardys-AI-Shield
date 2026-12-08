# Priority 2 — Batch 4 implementation: WEB-010, API-001 and API-002

- **WEB-010 Malformed-request anomaly:** one advisory finding when a synthetic web request is explicitly classified as malformed or its response classification is unexpected. The detector consumes categorical labels only.
- **API-001 Excessive API requests:** one aggregate advisory finding per fictional account and simulated-source pair when at least 20 API request events occur within an inclusive 60-second rolling window. The threshold and window are bounded and configurable.
- **API-002 API endpoint enumeration:** one aggregate advisory finding per fictional account and simulated-source pair when at least five distinct API endpoint classes occur within an inclusive 300-second rolling window. Repeated calls to the same endpoint class do not inflate the distinct endpoint count.

The API rules use only v3 synthetic account/source identifiers, endpoint categories, timestamps, and synthetic request references. They do not store or inspect API keys, tokens, request bodies, URLs, or real client/network identifiers. High request volume or endpoint fan-out alone does not establish malicious intent.

The alert contract and independent replay verifier now cover WEB-001–WEB-010 and API-001–API-002. Replay recomputes aggregate windows independently from the detector implementation. Persistence and dashboard integration remain outstanding.
