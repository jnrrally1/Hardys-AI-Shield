# Priority 6 corrective audit — bounded span, contract isolation, and fanout

**Base:** integration/additional-security-priorities at
`83c13bdb407840fab4e578f1db623a5574903b98`

## Correctness corrections

- Track each transitive component's earliest and latest timestamps. A merge is
  accepted only when the complete merged component remains within the configured
  correlation window.
- Validate event identifiers across the full input. Reuse of one synthetic
  event ID under different contract versions is rejected before grouping.
- Same-contract shared references continue to link alerts. Original alerts and
  duplicate observation counts remain retained.
- Clarify the contract policy: cross-contract shared-ID grouping is not allowed;
  an ID collision across contract versions is an input error.

## Bounded-work correction

The original grouping loop compared every pair of alerts sharing an event ID.
With the documented maxima (1,000 unique alerts and 500 references per alert),
the same alert pair could be compared repeatedly for each of 500 shared IDs.

The grouping pass now links only consecutive timestamp-sorted observations
for each event ID. This preserves connected components of the full pairwise
time-window graph while reducing repeated work. A maximum-fanout regression
fixture exercises 1,000 alerts, each referencing the same 500 event IDs.

## Regression tests

Tests cover transitive over-span rejection, exact-window acceptance,
same-contract event linking, cross-contract ID collision rejection, and the
maximum-fanout case.

## Safety and compatibility

Only already-validated synthetic alert envelopes are accepted. Event contracts,
detector logic, evidence digests, and database schemas are unchanged. Results
are advisory; no blocking, locking, or automated remediation is performed.
