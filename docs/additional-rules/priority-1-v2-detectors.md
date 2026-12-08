# Priority 1 — Session and privilege detector batches

These six detectors consume only the strict additive event-contract v2 parser. They do not modify or route events through the original v1 parser, six-rule storage, or schema-v2/v3/v4 evidence stores.

## Session rules

- **SESSION-001 — Concurrent synthetic sessions:** counts sessions created and not yet ended at each event timestamp; alerts only when the configured active-session limit is exceeded.
- **SESSION-002 — Expired-session activity:** reports activity strictly later than the matching expiry timestamp. Equal timestamps are ambiguous and do not alert.
- **SESSION-003 — Session churn:** counts distinct sessions created and terminated within a rolling window. High churn is an indicator, not proof of abuse.

## Privilege rules

- **PRIV-001 — Denied privilege-change attempt:** reports only explicitly denied role-change attempts. It never claims escalation.
- **PRIV-002 — Role change followed by resource access:** requires the same synthetic change reference, matching target account and strictly later allowed access. This is a sequence, not proof of causation or authorization failure.
- **PRIV-003 — Privileged action outside baseline:** compares the action and actor role against a caller-supplied, exact version-1 synthetic role/action baseline. The baseline is not authenticated; missing or malformed baseline data is rejected.

All thresholds are bounded exact integers. All input is fictional, in-memory, and offline. These functions are isolated detectors only; they are not yet registered in a durable evidence store or independently replay-verified. No live blocking or production telemetry is supported.
