# Priority 7 corrective audit — triage input validation

## Corrections

- Alert messages must be strings. Missing messages retain the existing empty-string default.
- Detection timestamps must parse as ISO-8601 date-times and include an explicit timezone.
- Valid UTC Z timestamps and explicit numeric UTC offsets are accepted; malformed and timezone-naive values are rejected.

## Tests

Synthetic tests cover non-string message values, the empty default, malformed dates,
timezone-naive timestamps, UTC Z timestamps and explicit offsets.

## Safety and compatibility

This is display-layer validation only. It preserves detector severity and does not
change v1-v4 event or alert contracts, evidence digests, databases or response behavior.
Alerts remain advisory. No live systems are accessed.