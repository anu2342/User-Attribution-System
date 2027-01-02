# Process Crash and Multi-Worker Acceptance

## Independent process validation

- Eight competing OS processes.
- Two successful claims and six rejected claims.
- Two actual SIGKILL process terminations.
- Natural expiry of shortened test leases.
- Premature recovery prevention verified.
- Stale ownership token rejection verified.
- Maximum three-attempt enforcement verified.
- Persistent terminal results verified.

## Multi-worker REST validation

- Two-worker Uvicorn configuration.
- Twelve concurrent duplicate submissions.
- Single attribution identifier and execution.
- Actual test API process group termination.
- Interrupted REST investigation recovery.
- Recovery attempt count verified.
- Twelve additional jobs reached terminal results.
- Previously completed result persisted after restart.

## Evidence

- PROCESS_CRASH_VALIDATION.json
- MULTIWORKER_REST_VALIDATION.json

## Limitations

All validation used temporary databases and synthetic requests.
The independent process test used shortened leases.
The REST crash test accelerated lease expiry after termination.
Neither test establishes physical power-loss durability.
Process-group termination does not independently establish
orphan cleanup after termination of only a parent worker.
