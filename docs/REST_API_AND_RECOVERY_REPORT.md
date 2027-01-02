# REST API Performance and Durable Recovery Report

## Implementation

- Maximum pending jobs: 100
- Concurrent leased jobs: 2
- Execution timeout: 300 seconds
- Lease duration: 360 seconds
- Maximum attempts: 3
- Recovery interval: 5 seconds
- Atomic admission and lease protection
- HTTP 503 overload protection

## Performance Results

| Metric | Result |
|---|---|
| submitted_jobs | 30 |
| unique_jobs | 30 |
| terminal_jobs | 30 |
| processing_statuses | {'PARTIAL': 30} |
| attribution_statuses | {'UNKNOWN': 30} |
| client_concurrency | 10 |
| configured_worker_limit | 2 |
| observed_peak_running_jobs | 2 |
| duration_seconds | 23.607 |
| jobs_per_second | 1.271 |
| mean_job_latency_ms | 6746.033 |
| median_job_latency_ms | 7385.647 |
| p95_job_latency_ms | 8641.479 |
| maximum_job_latency_ms | 9035.454 |
| p95_post_latency_ms | 763.381 |
| p95_get_latency_ms | 508.789 |
| post_requests | 30 |
| get_poll_requests | 373 |
| platform | Linux-7.0.0-31-generic-x86_64-with-glibc2.39 |
| python | 3.12.3 |
| logical_cpus | 2 |
| passed | True |
| child_cpu_seconds | 33.549 |
| child_peak_rss_mib | 92.5 |
| scope | Actual loopback Uvicorn REST API, production worker and Linux evidence provider, synthetic requests, temporary database and keys. No verified file operations generated. |

## Recovery Validation

| Check | Result |
|---|---|
| http_queue_overload | PASSED |
| duplicate_at_capacity | PASSED |
| conflicting_duplicate | PASSED |
| expired_lease_recovery | PASSED |
| recovery_attempt_count | PASSED |
| queue_capacity_release | PASSED |
| restart_persistence | PASSED |
| scope | Actual single-worker Uvicorn HTTP API with isolated database, seeded queue and simulated expired lease. No forced process crash or power loss. |

## Limitations

- Synthetic requests and isolated database.
- Seeded queue and simulated lease expiry.
- Temporary trigger removed deferred test jobs.
- Forced crashes and power loss not tested.
- Multi-worker HTTP deployment not validated.
- Linux independent authenticity remains unresolved.
- PAS integration requires the external contract.
- Peak RSS is not aggregate memory usage.
- Original database retained 24 PARTIAL jobs.
