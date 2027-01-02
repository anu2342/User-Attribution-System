# Windows Access Candidate Attribution

## Implementation

Windows Security access rights are classified for creation,
modification, metadata changes and rename investigations.

Relevant independently validated Security records may identify
observed actor candidates without asserting successful operations.

## Security Boundaries

- Host and investigation time-window checks remain mandatory.
- Candidate evidence requires matching Windows paths.
- Candidate evidence requires signed boot identity.
- Independent evidence validation is required by the investigation.
- Known conflicting object identities are rejected.
- Missing object identity is explicitly disclosed.
- USN evidence remains separate from actor attribution.
- Access candidates cannot establish VERIFIED attribution.
- Existing verified deletion correlation remains unchanged.

## Limitations

Windows Security Event 4663 and USN records do not independently
establish a causal relationship between an actor and a completed
filesystem operation.

Creation, modification, metadata change and rename candidates
therefore remain UNKNOWN unless stronger evidence is available.

Live deployment and production REST API candidate validation
remain pending until executed on the Windows host.
