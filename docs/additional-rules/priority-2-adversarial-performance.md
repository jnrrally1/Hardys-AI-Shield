# Priority 2 adversarial and performance validation

The adversarial suite checks that the v3 parser rejects non-synthetic events,
wrong contract versions, unexpected raw request/credential/network fields,
duplicate identifiers/references, mixed invalid batches, unknown labels and
duplicate scenario identities. The tests use documentation-only IP literals and
synthetic references, never live targets or credentials.

`app.priority2_benchmark` measures end-to-end execution of the 30-rule detector
registry against a caller-supplied synthetic v3 batch. It reports min/median/p95/p99
latency, median throughput and deterministic alert count. Batch size and repeat
count are bounded. No acceptance threshold is hard-coded: reports are measurements,
not a performance pass, production-capacity claim or SLO.

Run locally using an explicitly synthetic event fixture and preserve the raw output
alongside Python version, operating system, CPU context and workload composition.
A meaningful acceptance target must be agreed before interpreting measurements.
