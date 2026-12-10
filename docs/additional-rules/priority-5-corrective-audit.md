# Priority 5 corrective audit — branch-preserving chain deduplication

**Branch:** `fix/priority-5-correlation-incident-deduplication`  
**Base:** `integration/additional-security-priorities` at `83c13bdb407840fab4e578f1db623a5574903b98`

## Finding addressed

CORR-001 and CORR-002 could emit repeated incidents for alternative successful
login/session paths through the same downstream action chain. Deduplication
must suppress those alternate paths without hiding distinct role changes,
sensitive-data operations, or API requests.

## Grouping policy

- CORR-001 deduplication key: rule, actor, simulated source, first selected
  failed-login event ID, role-change event ID, and sensitive-data-operation
  event ID. For one initiating episode and one downstream action pair, retain
  the earliest qualifying successful-login chain.
- Distinct role-change or sensitive-data-operation event IDs remain separate
  incidents, even when they share the same initiating failed-login episode.
- CORR-002 deduplication key: rule, actor, simulated source, first selected
  password-reset event ID, and API-request event ID. For one initiating reset
  episode and one API request, retain the earliest qualifying session chain.
- Distinct API-request event IDs remain separate incidents. A different first
  failure/reset event also remains a distinct initiating episode.
- Incident IDs are derived from these grouping keys, so alternative login or
  session paths do not change the ID, while distinct downstream actions do.
- Each incident retains only the IDs from its selected complete chain.

## Regression coverage

Tests verify deduplication of alternative successful-login/session paths,
preservation of distinct role-change/data-operation/API-request branches, and
inclusive authentication-window and full correlation-window boundaries for
both rules. Fixture timestamps and synthetic references are unique.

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