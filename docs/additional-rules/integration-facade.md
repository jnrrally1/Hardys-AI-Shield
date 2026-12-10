# Additional-priority integration facade

The integration branch adds `app/additional_rules_integration.py` as a single
entry point for the 62 new rule detectors while preserving strict event
contract boundaries:

| Contract | Priority | Rules | Dispatcher |
|---|---:|---:|---|
| v1 | 1 | 6 | Additional authentication/account-recovery detectors |
| v2 | 1 | 6 | Session/privilege detectors; requires explicit fictional baseline |
| v3 | 2 | 30 | Combined WEB/API/DATA dispatcher |
| v4 | 3 | 20 | Combined infrastructure/availability/integrity/monitoring dispatcher |

A caller selects exactly one contract version for a homogeneous event batch.
The facade does not coerce, merge, or reinterpret event contracts. The
Priority 1 v2 baseline is mandatory and explicit; it is rejected for all other
versions.

This is an additive integration adapter. It does not replace the original
six-rule v1 parser, alter schema-v2 persistence, or silently attach the new
evidence stores to the legacy dashboard. Existing contract-specific evidence
and reviewer adapters remain separate.

All 62 new rules remain advisory synthetic indicators. No live systems are
contacted and no automated blocking or remediation is performed.
