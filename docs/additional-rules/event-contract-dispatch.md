# Event contract dispatch

`normalize_versioned_events` selects exactly one parser for a non-empty batch:
- Events with no `event_version` field are validated by the unchanged v1 parser.
- Events with exact integer `event_version = 2` are validated by the additive v2 parser.
- Mixed versions, booleans, unsupported versions, malformed objects, and empty batches are rejected.

The dispatcher never strips fields or attempts to repair a malformed event. Existing v1 parser behavior is unchanged.
