# Priority 3 performance measurement

`app/priority3_benchmark.py` provides bounded measurement of the complete
20-rule v4 dispatcher. It reports minimum, median, p95, p99 and median event
throughput and verifies deterministic alert counts across repeats.

No acceptance threshold or production SLO is configured. The benchmark must
be run on the intended local Windows hardware and Python environment before
performance acceptance. Synthetic measurements do not establish capacity.
