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
