# User Attribution System (UAS) – Architecture

## 1. System Architecture

```mermaid
flowchart TD
    A[Client / Investigator] --> B[FastAPI]
    B --> C[API Authentication]
    C --> D[Attribution Job Queue]
    D --> E[Background Worker]

    E --> F[Evidence Providers]

    F --> G[Windows Evidence Provider]
    F --> H[Linux Evidence Provider]

    G --> I[Windows Security Event Evidence]
    G --> J[USN Journal Evidence]
    H --> K[Linux Audit Evidence]

    I --> L[Evidence Normalization]
    J --> L
    K --> L

    L --> M[Evidence Correlation]
    M --> N[Evidence Validation]

    N --> O[SHA-256 Integrity Check]
    N --> P[Ed25519 Signature Verification]
    N --> Q[Collector Trust Validation]

    O --> R[Attribution Engine]
    P --> R
    Q --> R

    R --> S[Result Mapper]
    S --> T[SQLite Job Database]
    S --> U[Attribution API Response]

    V[Signed Manifest Storage] --> N
    W[SQLite Manifest Database] --> V
```

## 2. Main Components

1. **API Layer** – Receives investigation requests through FastAPI.
2. **Authentication** – Validates API keys and authorized hosts.
3. **Attribution Job Queue** – Manages investigation jobs and background processing.
4. **Evidence Providers** – Collects available Windows and Linux operating-system evidence.
5. **Windows Security Event Evidence** – Processes Windows file-access audit events.
6. **USN Journal Evidence** – Provides filesystem-change corroboration from NTFS journal records.
7. **Linux Audit Evidence** – Provides the Linux audit evidence integration.
8. **Normalization** – Converts native evidence into a common internal representation.
9. **Correlation** – Connects related file activity, account identity, and login-session evidence.
10. **Validation** – Checks evidence digests, signed manifests, digital signatures, and collector trust.
11. **Attribution Engine** – Determines the strongest attribution supported by the available evidence.
12. **Database** – Stores investigation jobs and signed evidence manifests in SQLite.
13. **Result Mapper** – Produces structured attribution API responses.

## 3. Evidence Processing

The system processes available evidence through the following stages:

1. Collect operating-system evidence.
2. Normalize collected records.
3. Correlate file activity with identity and session information.
4. Validate evidence integrity and collector trust.
5. Evaluate attribution conditions.
6. Return VERIFIED, PARTIAL, or UNKNOWN outcomes according to the available evidence.

## 4. Important Security Limitation

Cryptographic integrity does not automatically establish the authenticity of the original operating-system event.

Windows Security Event ID 4663 indicates access to an audited object but does not independently prove successful file modification.

USN Journal records can corroborate filesystem changes but do not independently identify the responsible account or process.

The architecture describes the current working prototype. Independent collector trust, production-grade key management, and deployment hardening require further validation.