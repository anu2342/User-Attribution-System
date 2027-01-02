# UAS Performance and Regression Report

Generated: 2027-01-01T16:28:16.778806+00:00

## Environment

- OS: Linux-7.0.0-31-generic-x86_64-with-glibc2.39
- Architecture: x86_64
- Python: 3.12.3
- Logical CPUs: 2

## Full Regression Results

- Passed: 255
- Failed: 0
- Success rate: 100%
- Pytest execution: 3.95 seconds
- Wall time: 4.79 seconds
- CPU utilization: 63%
- Peak RAM: 69708 KiB
- Exit status: 0

## SQLite Job Lifecycle Benchmark

- Iterations: 500
- Workload: Job creation and retrieval
- Mean latency: 31.753 ms
- Median latency: 13.659 ms
- P95 latency: 128.309 ms
- Maximum latency: 383.272 ms
- Throughput: 31.49 job cycles/second
- Total duration: 15.879 seconds

## Implemented Improvements

- Linux path and descriptor metadata detection.
- Central Linux syscall argument comparison.
- Windows signed XML field binding.
- Windows supporting event signature verification.
- Conservative Windows deletion correlation.
- USN operation classification and signed field validation.
- Atomic API job idempotency and conflict handling.
- Session boot identity and timestamp checks.
- Expanded security and regression coverage.

## Outstanding Limitations

- Linux independent source authenticity remains unverified.
- Windows deletion correlation does not establish verified actor attribution.
- Windows rename pairing requires stable object identity.
- USN filename matching cannot establish full path identity.
- Live Windows regression testing remains outstanding.
- PAS integration and bounded worker timeout acceptance remain outstanding.
- This benchmark measures local database operations, not HTTP API
  or complete attribution processing throughput.
- Final GitHub CI verification remains pending.

## Windows Live Production API — 2 January 2027

| Metric | Observed result |
|---|---|
| Full regression tests | 306 passed |
| Failed tests | 0 |
| Regression duration | 6.14 seconds |
| Dependency warnings | 1 |
| Live API cycle | 1073.99 ms |
| Original signed manifests | 14 |
| Normalized evidence records | 9 |
| Attribution status | VERIFIED |
| Processing status | COMPLETED |

Measurement scope: one actual Windows deletion attribution
through a loopback Uvicorn server, production isolated worker,
registered collector evidence and persistent SQLite job storage.
The API cycle includes polling overhead and is not a throughput
or concurrent-load benchmark.
