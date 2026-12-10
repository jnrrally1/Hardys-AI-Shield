# Priority 1 additional-rule performance measurement

`app/additional_benchmark.py` measures the v1 and v2 additional-rule detector
families independently. It bounds event count and repeat count, reports minimum,
median, p95, p99 and median throughput, and checks deterministic alert counts.

No numeric acceptance threshold is configured. This is a measurement harness,
not a performance pass. The user's intended local Windows hardware and Python
environment must be benchmarked before performance acceptance.
