# Protected USN Automation and Historical Evidence Retrieval

## Implementation

- Protected Windows USN collector deployment.
- SYSTEM scheduled collection every five minutes.
- Persistent NTFS journal cursor.
- Journal volume and journal ID validation.
- Ed25519 signature and SHA-256 digest verification.
- Content-addressed historical evidence archives.
- Historical and current evidence retrieval.
- Duplicate signed evidence handling.
- Conflicting validated evidence rejection.
- Bounded archive queries.

## Live Windows Validation

Date: 2 January 2027

Scheduled task: UAS-Protected-USN-Collection

Execution account: NT AUTHORITY\SYSTEM

Scheduler return code: 0

Verified signed records: 1921

Matching controlled test records: 5

Archived batches at validation: 3

Scheduler completion events: 102 and 201.

Signature verification: PASSED

Digest verification: PASSED

Persistent cursor advancement: PASSED

Battery restrictions were disabled for this task
to permit collection while operating on battery power.

## Resource Controls

- Collection interval: 5 minutes.
- Maximum archive capacity: 1 GiB.
- Maximum individual evidence batch: 64 MiB.
- Maximum API archive query: 128 MiB.
- Maximum API query records: 100000.
- Maximum archive files per query: 512.
- Minimum collector free disk space: 2 GiB.
- Automatic historical evidence deletion: disabled.

## Trust Boundary

USN evidence corroborates filesystem operations.
It does not independently establish actor identity.

Archive SHA-256 verification is supplemented by
record-level signature, host, collector registry,
digest and NTFS identity validation.

## Outstanding Limitations

- Complete journal coverage is not independently proven.
- Archive queries are not time-indexed.
- Large archives may exceed query resource limits.
- Historical API retrieval requires live Windows validation.
- Crash-recovery scenarios require further testing.
- Windows deployment automation scripts must be
  incorporated into the repository.
- SYSTEM privileges are used for the current lab collector.
- Long-duration unattended scheduling remains untested.

## Live Historical REST API Validation

Date: 2 January 2027

Deployment commit: d78edaf

- Historical CREATED investigation: PASSED.
- Expected and retrieved signed USN records: 3.
- Historical MODIFIED investigation: PASSED.
- Expected and retrieved signed USN records: 4.
- Both investigations returned PARTIAL / UNKNOWN.
- Actor identity remained null.
- Independent actor trust boundary preserved.
- CREATED investigation latency: 2124.77 ms.
- MODIFIED investigation latency: 2140.45 ms.
- Mean sequential investigation latency: 2132.61 ms.

These measurements include polling overhead and do not
represent a concurrent production load benchmark.

## Scheduled Collector Recovery Improvements

- Scheduled collector implementation incorporated into repository.
- PowerShell launcher incorporated into repository.
- Staged capture before evidence publication.
- Signature and digest verification before publication.
- Archive publication before cursor advancement.
- Atomic latest evidence and cursor replacement.
- Concurrent scheduled collector execution protection.
- Interrupted staging recovery.
- Empty capture rejection with cursor preservation.
- Journal identity and retention validation.
- Safe retry after simulated cursor publication failure.

## Regression Validation

- Focused recovery and integration tests: 38 passed.
- Full regression suite: 414 passed.
- Failed tests: 0.
- Dependency deprecation warnings: 1.
- Full suite execution time: 10.29 seconds.

## Remaining Deployment Validation

The repository recovery improvements have passed simulated
failure tests but have not yet been deployed to Windows.

Windows locking, actual process interruption, scheduled
execution and recovery require live validation.

Capture completeness is not independently established.
The approved collector fingerprint must be provisioned
in the protected configuration directory before deployment.

## Live Windows Recovery Validation

Date: 2 January 2027
Deployment commit: 54123bf

- Protected deployment SHA-256 verification: PASSED.
- Approved public key fingerprint verification: PASSED.
- Windows interprocess lock rejection: PASSED.
- Lock reacquisition: PASSED.
- Simulated interrupted staging recovery: PASSED.
- SYSTEM scheduled execution: PASSED.
- Scheduled task exit code: 0.
- Verified signed records: 863.
- Controlled test records: 5.
- Signature and digest validation: PASSED.
- Cursor before collection: 20505439360.
- Cursor after collection: 20505530024.
- Final scheduled task state: Ready.
- Full regression suite: 414 passed.
- GitHub CI run: 53287578491.
- All three Linux compatibility environments passed.

The interrupted staging scenario was simulated on Windows.
Forced process termination and power-loss durability have
not been independently validated.
