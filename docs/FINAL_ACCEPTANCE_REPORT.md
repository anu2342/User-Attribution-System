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

## Live Windows Production Acceptance — 2 January 2027

### Source and regression verification

- Implementation commit: 588b492
- Full regression: 306 passed, 0 failed
- Regression execution time: 6.14 seconds
- Existing dependency deprecation warnings: 1
- GitHub Actions run: 53277007987 — PASSED

### Live collector validation

- Deployment SHA256 verification: PASSED
- Scheduled collector execution: PASSED
- Original signed manifests: 14
- Normalized evidence records: 9
- Registered collector signature validation: PASSED
- Signed boot identity validation: PASSED
- Live deletion correlation: PASSED
- Primary evidence: WIN-3219510
- Supporting deletion evidence: WIN-3219511
- Login evidence: WIN-3217043

### Production HTTP API validation

- Attribution ID: 3da3c7bc-7c1b-4d80-baa7-ea28dd5e7421
- Event ID: LIVE-SIGNED-DELETE-3219511
- Host: HOST-WIN-001
- Processing status: COMPLETED
- Attribution status: VERIFIED
- Actor attribution: PASSED
- Login account correlation: PASSED
- Session correlation: PASSED
- Independent collector trust: TRUE
- Production isolated worker: PASSED
- HTTP POST: 202 Accepted
- HTTP GET: 200 OK
- Result limitations: None reported for this event
- Account classification: UNKNOWN
- Total observed API cycle: 1073.99 milliseconds
- Temporary API server shutdown: PASSED

### Outstanding project-wide limitations

- PAS integration requires the external interface contract.
- Independent Linux event authenticity remains unverified.
- Central audit server storage expansion remains blocked.
- V2 signed checkpoint automation and application integration
  remain pending.
- Complete live Windows operation coverage, including stable
  rename correlation, remains unverified.
- Current boot identity depends on collector-reported Windows
  operating system boot time, not hardware-backed attestation.
- Single-event API latency is not a production load benchmark.

The successful Windows deletion scenario does not establish
complete acceptance of every supported operating system,
operation type or external integration.
