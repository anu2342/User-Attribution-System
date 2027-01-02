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
