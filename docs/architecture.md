
# User Attribution System – Architecture

## System Architecture

```mermaid
flowchart TD
    A[Client / Investigator] --> B[FastAPI]
    B --> C[API Authentication]
    C --> D[Attribution Job Queue]
    D --> E[Background Worker]

    E --> F[Evidence Providers]
    F --> G[Windows Evidence Provider]
    F --> H[Linux Evidence Provider]

    G --> I[Evidence Normalization]
    H --> I

    I --> J[Evidence Correlation]
    J --> K[Evidence Validation]

    K --> L[SHA-256 Integrity Check]
    K --> M[Ed25519 Signature Verification]
    K --> N[Collector Trust Validation]

    L --> O[Attribution Engine]
    M --> O
    N --> O

    O --> P[Result Mapper]
    P --> Q[SQLite Job Database]
    P --> R[Attribution API Response]

    S[Signed Manifest Storage] --> K
    T[SQLite Manifest Database] --> S
</mermaid>
```

## Main Components

1. API Layer – Receives investigation requests.
2. Authentication – Checks API keys and authorized hosts.
3. Evidence Providers – Collects operating-system evidence.
4. Normalization – Converts native events into a common format.
5. Correlation – Connects related evidence.
6. Validation – Checks integrity, signatures, and trust.
7. Attribution Engine – Determines available user and session attribution.
8. Database – Stores jobs and signed evidence manifests.
9. Result Mapper – Produces structured API responses.

## Important Note

The architecture describes the current prototype. Collector trust and production-grade security controls still require further implementation.
