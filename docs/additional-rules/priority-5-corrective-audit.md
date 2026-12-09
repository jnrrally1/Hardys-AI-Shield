# Priority 5 corrective audit — earliest-chain deduplication

**Branch:** `fix/priority-5-correlation-incident-deduplication`  
**Base:** `integration/additional-security-priorities` at `83c13bdb407840fab4e578f1db623a5574903b98`

## Finding addressed

CORR-001 and CORR-002 could emit multiple incidents for the same initiating
failure/reset episode when multiple successful logins, sessions, role changes,
data operations or API observations completed overlapping chains.

## Grouping policy

- CORR-001 is grouped by (rule, actor, simulated source, first selected failed-login event ID).
- CORR-002 is grouped by (rule, actor, simulated source, first selected password-reset event ID).
- For each group, only the earliest complete chain is retained, ordered by terminal
  event time and then stable event IDs. A later chain for the same initiating
  event does not create another incident.
- A different first failure/reset event remains a distinct initiating episode.
- Incident IDs are derived from the grouping key and remain stable when later
  downstream records are added to the same episode.
- Each incident retains only the IDs from its selected complete chain; later
  alternative chains are not mixed into the evidence.

## Regression coverage

Tests reproduce both duplicate cases, exercise alternative downstream branches,
and pin inclusive authentication-window and full correlation-window boundaries
for both rules. Fixture timestamps and synthetic references are unique.

## Safety and compatibility

The implementation remains synthetic-only, uses the existing strict v1-v4
normalizers, and does not change event schemas or digest formats. Incidents
remain advisory review records. No automated blocking, locking or remediation
is introduced. No live University of Ghana/iEnabler systems, logs, accounts,
or databases are accessed.

## Validation

Integration pre-change baseline: 512 tests passed in GitHub Actions run #353.
The previous PR #71 revision passed 514 tests in GitHub Actions run #356.
The revised branch requires its own complete GitHub Actions run. Local Windows
testing remains UNVERIFIED in the current execution environment.