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
