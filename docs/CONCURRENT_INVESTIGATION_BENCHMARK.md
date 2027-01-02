# Concurrent Investigation Benchmark

- Platform: Linux-7.0.0-31-generic-x86_64-with-glibc2.39
- Python: 3.12.3
- Logical CPUs: 2
- Submitted jobs: 30
- Successful jobs: 30
- Failed jobs: 0
- Configured concurrency: 2
- Observed peak concurrency: 2
- Total duration: 6.517 seconds
- Throughput: 4.604 jobs/second
- Mean latency: 3313.796 ms
- Median latency: 3374.204 ms
- P95 latency: 6042.488 ms
- Maximum latency: 6496.221 ms
- Parent peak RSS: 42.781 MiB
- Maximum child RSS: 42.781 MiB
- Parent CPU time: 0.450 seconds
- Child CPU time: 8.249 seconds

## Scope

This benchmark exercises actual isolated process execution
with a synthetic workload and the configured concurrency semaphore.

Latency includes waiting for an investigation slot.
RSS measurements are not aggregate simultaneous memory usage.

This is not a production REST API or live evidence load benchmark.

## Result

PASS: All submitted jobs completed within the configured
concurrency boundary.
