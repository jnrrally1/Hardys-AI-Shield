# Priority 5 corrective audit — correlation incident deduplication

**Branch:** `fix/priority-5-correlation-incident-deduplication`  
**Base:** `integration/additional-security-priorities` at `83c13bdb407840fab4e578f1db623a5574903b98`

## Finding addressed

The initial CORR-001 implementation could emit separate incident IDs when
multiple successful logins completed the same failed-login episode and led to
the same role-change/data-operation pair. CORR-002 could similarly emit
separate incidents for multiple sessions following the same reset episode and
preceding the same API-authentication inconsistency.

## Correction

- CORR-001 now groups by actor, target, simulated source, selected initiating
  failed-login event IDs, role-change event ID, and data-operation event ID.
  All qualifying successful-login event IDs are retained in the single
  incident's contributing evidence.
- CORR-002 now groups by actor, simulated source, selected reset event IDs, and
  API inconsistency event ID. All qualifying session event IDs are retained.
- Distinct initiating event sets and distinct downstream operations remain
  separately identifiable.
- Incident IDs intentionally exclude the aggregated success/session IDs, so
  adding another qualifying event to the same episode does not create a second
  incident identity.

## Regression coverage

New tests reproduce multiple successful logins after one failed-login episode
and multiple sessions after one reset episode. Each must yield exactly one
incident while preserving all qualifying event IDs.

## Safety and limitations

The implementation remains synthetic-only, contract-version isolated, and
advisory. Grouping is a deterministic heuristic; it does not prove compromise,
causation, or authorization. No live University of Ghana/iEnabler systems,
logs, databases, or accounts are accessed. No automated blocking or response
is introduced.

## Validation status

GitHub Actions validation is required on this branch. Local Windows testing
and performance acceptance remain pending until separately performed.
