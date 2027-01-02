# USN Historical Archive Indexing

## Implementation

- UTC time-range indexes for content-addressed archive batches.
- Atomic index publication during scheduled collection.
- Historical index migration utility.
- Bounded fallback for missing or malformed indexes.
- Existing archive digest and record signature checks retained.
- Archive directory symlink rejection.

## Limitations

Index metadata is a retrieval hint, not authenticated evidence.
A modified but structurally valid index could omit relevant batches.
Excluded archive coverage is explicitly disclosed.
Missing indexes may still cause bounded query limits to be reached.
Directory enumeration remains linear in archive file count.
USN evidence does not establish actor identity.

Live Windows deployment and historical REST validation remain pending.

## Authenticated index hardening

Version 2 indexes use Ed25519 signatures with a dedicated
manifest purpose, collector identity and host binding.
Index-based exclusion requires active collector registration,
approved fingerprint and successful signature verification.

Unsigned, malformed, tampered, revoked or cross-host indexes
cannot exclude batches. Bounded fallback is used instead.

Historical migration verifies original signed records before
publishing signed indexes under the collection lock.

Index signatures authenticate collector-issued metadata,
not archive completeness or original filesystem causality.
Selected archives still require content digest and record
signature validation. Live deployment remains pending.

## Live Windows Signed-Index Acceptance — 2 January 2027

### Deployment and integrity validation

- Implementation commit: c1cc567.
- Implementation CI run: 53293702160 — PASSED.
- Protected application files verified: 46.
- Active SYSTEM collector deployed under the protected code directory.
- Historical migration: 14 indexes, zero skipped.
- Final cryptographic validation: 18 signed indexes.
- Verified archived records: 38,932.
- New automatic collection: 957 signed records.
- Scheduled task LastTaskResult: 0.
- Automatic signed-index publication: PASSED.
- Persisted collector registry validation: PASSED.

### Production REST acceptance

| Operation | POST | GET | Selected archives | Excluded archives | Latency |
|---|---|---|---|---|---|
| CREATED | 202 | 200 | 1 | 17 | 800.62 ms |
| MODIFIED | 202 | 200 | 1 | 17 | 794.57 ms |

Both investigations returned PARTIAL / UNKNOWN.
Expected historical evidence was recovered.
Actor, login account and session remained null.
Independent actor attribution trust remained false.

Historical archive exclusion: 94.44 percent.
Mean observed REST latency: 797.595 ms.

### Deployment corrections

The initial deployment targeted a directory different from
the SYSTEM launcher's active code directory. The active
directory was subsequently updated and verified.

Missing historical indexes were rebuilt from verified
archive batches. The persisted registry was loaded using
the production security service. Existing trust registrations
and signing keys were preserved.

### Acceptance evidence

Windows protected results:
C:\ProgramData\UAS-USN-Collector\logs\signed_index_api_results.json

### Limitations

Signed indexes authenticate archive retrieval metadata,
not original event authenticity or journal capture completeness.
USN evidence alone cannot establish a verified actor.
Missing or rejected indexes require bounded fallback.
The two observed REST timings are not a load benchmark.
