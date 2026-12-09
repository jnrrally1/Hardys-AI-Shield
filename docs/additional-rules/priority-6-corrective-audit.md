# Priority 6 corrective audit — bounded incident span and contract isolation

**Base:** integration/additional-security-priorities at 83c13bdb407840fab4e578f1db623a5574903b98

## Corrections

- Overlap components now track their earliest and latest timestamps; a merge is
  accepted only when the complete merged component remains within the configured
  correlation window. A chain of individually valid pairwise links can no longer
  create an incident whose total span exceeds the bound.
- Synthetic event identifiers are checked across the entire input before grouping.
  Reuse of the same event ID under different contract versions is rejected.
- Same-contract shared references continue to link alerts. Duplicate observations
  and original alert payloads remain retained as before.

## Tests

Regression tests cover transitive over-span rejection, exact-window acceptance,
same-contract event linking, and cross-contract ID collision rejection.

## Safety and compatibility

Only already validated synthetic alert envelopes are accepted. Event contracts,
detector logic, evidence digests and database schemas are unchanged. Results are
advisory; no blocking, locking or automated remediation is performed.
