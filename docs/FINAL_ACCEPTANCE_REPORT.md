# UAS Final Acceptance and Validation Report

Date: 2027-01-01

## Regression Results

- Total tests: 269
- Passed: 269
- Failed: 0
- Execution time: 8.18 seconds
- Warnings: 1 dependency deprecation warning
- Git diff validation: PASSED

## Application Improvements

- Cooperative investigation timeout: 300 seconds
- Maximum change window: 3600 seconds
- Maximum evidence references: 100
- Explicit unresolved PAS reference limitation
- Preliminary Windows deletion evidence preservation
- Independent trust validation for USN evidence
- HTTP acceptance and idempotency testing

## Central Audit Checkpoint V2

- Schema version: 2.0
- Coverage: FILE_PREFIX
- Verified byte length: 14933594112
- Historical byte-range verification: PASSED
- Independent Ed25519 signing: PASSED
- Signature transfer verification: PASSED
- Central signature verification: PASSED
- Immutable checkpoint protection: PASSED

Checkpoint SHA-256:
290b08920434ef7388bb92e68b2facb34dce8637afdb6e4e911e8867ad7c6fed

Signature SHA-256:
3906786e8892bb4a389ceea33895882c6940e91cccf1a702f29fc48c8741fcca

## Outstanding Limitations

- Original Linux event authenticity remains unverified.
- Automated V2 checkpoint scheduling and integration pending.
- Central audit server storage expansion pending.
- Windows verified deletion and stable rename identity pending.
- Live Windows regression pending.
- PAS integration requires external interface contract.
- Blocking synchronous I/O is not covered by a hard timeout.
- USN full-path and stable object identity remain unverified.
- Live network and collector performance testing pending.

## Release Status

- Local regression: PASSED
- Final GitHub CI: PENDING
- Full assignment acceptance: NOT YET ESTABLISHED

## HTTP Performance

Scope: In-process HTTP API with synthetic evidence and
temporary SQLite database, not production performance.

```json
{
  "cycles": 100,
  "http_requests": 200,
  "mean_ms": 51.723,
  "median_ms": 41.838,
  "p95_ms": 91.038,
  "max_ms": 144.243,
  "cycles_per_second": 19.332,
  "elapsed_seconds": 5.173,
  "scope": "In-process HTTP API with synthetic evidence and temporary SQLite database"
}
```

## Additional Evidence Hardening and Worker Isolation

- Full regression: 280 passed, 0 failed.
- Execution time: 12.56 seconds.
- Warnings: 1 existing dependency deprecation warning.
- USN quoted CSV field preservation implemented.
- Windows invalid login identifier rejection implemented.
- Cross-computer login correlation protection implemented.
- Windows and USN evidence input limits implemented.
- Production investigation process isolation implemented.
- Blocking worker timeout utility tested.
- Existing 300-second investigation timeout retained.

### Remaining Validation

- Descendant subprocess termination and large IPC result handling.
- Live Windows worker execution.
- Windows deletion actor verification and stable rename identity.
- USN full-path and stable object identity.
- Linux independent event authenticity.
- Central checkpoint automation and application integration.
- Central audit server storage expansion and retention.
- PAS integration pending external interface contract.
- Live network and collector performance testing.

Local regression: PASSED.
GitHub Actions validation: PENDING.
Full assignment acceptance: NOT YET ESTABLISHED.
