# Concurrent Investigation Benchmark

- Platform: Linux-7.0.0-31-generic-x86_64-with-glibc2.39
- Python: 3.12.3
- Logical CPUs: 2
- Submitted jobs: 30
- Successful jobs: 30
- Failed jobs: 0
- Configured concurrency: 2
- Observed peak concurrency: 2
- Total duration: 6.185 seconds
- Throughput: 4.850 jobs/second
- Mean latency: 3396.423 ms
- Median latency: 3551.536 ms
- P95 latency: 6061.190 ms
- Maximum latency: 6175.756 ms
- Parent peak RSS: 42.676 MiB
- Maximum child RSS: 42.703 MiB
- Parent CPU time: 0.398 seconds
- Child CPU time: 7.158 seconds

## Scope

This benchmark exercises actual isolated process execution
with a synthetic workload and the configured concurrency semaphore.

Latency includes waiting for an investigation slot.
RSS measurements are not aggregate simultaneous memory usage.

This is not a production REST API or live evidence load benchmark.

## Result

PASS: All submitted jobs completed within the configured
concurrency boundary.
