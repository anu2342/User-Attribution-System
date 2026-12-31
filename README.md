# User Attribution System (UAS)

**A Python-based cybersecurity investigation system for correlating operating-system file activity with user identities and login sessions.**

## 1. Project Overview

The User Attribution System (UAS) is an API-driven cybersecurity investigation platform designed to analyze file activity and correlate available operating-system security evidence with user accounts and login sessions.

The system collects, normalizes, validates, and correlates evidence to generate structured attribution results with supporting evidence and explicit limitations.

### Key Objectives

- Investigate file activity across Windows and Linux environments.
- Collect and normalize operating-system security events.
- Correlate file activity with user identities and login sessions.
- Validate evidence integrity using SHA-256 digests.
- Sign evidence manifests using Ed25519 cryptography.
- Persist signed evidence manifests in SQLite.
- Process attribution requests through background jobs.
- Provide authenticated API access and host authorization.
- Report incomplete or untrusted evidence transparently.

## 2. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11+ | Core development |
| FastAPI | REST API |
| Pydantic | Data validation |
| SQLite | Job and evidence storage |
| Pytest | Automated testing |
| Psutil | System information |
| Cryptography | Ed25519 digital signatures |
| Windows Security Logs | Windows evidence collection |
| Linux Audit Logs | Linux evidence collection |

The current development environment was verified using Python 3.12.10.

## 3. System Architecture

The system follows a modular architecture:

1. **API Layer:** Receives and authenticates investigation requests.
2. **Evidence Collection Layer:** Collects available operating-system security evidence.
3. **Adapter Layer:** Normalizes operating-system-specific event records.
4. **Correlation Layer:** Connects related file activity, identity, and session evidence.
5. **Evidence Validation Layer:** Checks evidence integrity, manifests, signatures, and trust conditions.
6. **Attribution Layer:** Determines the available attribution result.
7. **Worker Layer:** Processes background jobs and handles interrupted jobs.
8. **Database Layer:** Stores job information and signed evidence manifests.

### Architecture Diagram

```mermaid
flowchart TD
    A["Client / Swagger UI"] --> B["FastAPI API Layer"]
    B --> C["API Authentication"]
    C --> D["Host Authorization"]
    D --> E["Request Validation"]
    E --> F["Background Job Processing"]

    F --> G["Evidence Collection"]
    G --> H["Windows Security Log Component"]
    G --> I["Linux Audit Log Component"]

    H --> J["OS-Specific Adapters"]
    I --> J
    J --> K["Normalized Evidence Records"]

    K --> L["SHA-256 Digest Generation"]
    L --> M["Ed25519 Manifest Signing"]
    M --> N["Evidence Trust and Integrity Validation"]

    N --> O["Evidence Correlation"]
    O --> P["User and Session Attribution"]
    P --> Q["Attribution Result Mapping"]

    F --> R[("SQLite Job Storage")]
    M --> S[("SQLite Manifest Storage")]
    Q --> R

    R --> T["GET Attribution Result"]
    T --> U["VERIFIED / PARTIAL / UNKNOWN"]
```


## 4. Project Structure

```text
UAS_Project/
â”œâ”€â”€ app/
â”‚   â”œâ”€â”€ adapters/
â”‚   â”œâ”€â”€ api/
â”‚   â”œâ”€â”€ database/
â”‚   â”œâ”€â”€ evidence/
â”‚   â”œâ”€â”€ models/
â”‚   â”œâ”€â”€ security/
â”‚   â”œâ”€â”€ services/
â”‚   â”œâ”€â”€ workers/
â”‚   â””â”€â”€ main.py
â”œâ”€â”€ docs/
â”œâ”€â”€ scripts/
â”œâ”€â”€ tests/
â”œâ”€â”€ logs/
â”œâ”€â”€ .env.example
â”œâ”€â”€ .gitignore
â”œâ”€â”€ pytest.ini
â”œâ”€â”€ requirements.txt
â”œâ”€â”€ sample_request.json
â”œâ”€â”€ TEST_RESULTS.txt
â””â”€â”€ README.md
```
### Step 5: Start the Applicationpython3 - <<'PY'
from pathlib import Path

p = Path("README.md")
s = p.read_text(encoding="utf-8")

start = s.index("## 4. Project Structure")
end = s.index("### Step 5: Start the Application", start)

new = """## 4. Project Structure

''python3 - <<'PY'
from pathlib import Path

p = Path("README.md")
s = p.read_text(encoding="utf-8")

start = s.index("## 4. Project Structure")
end = s.index("### Step 5: Start the Application", start)

new = """## 4. Project Structure

```text
User-Attribution-System/
├── app/
│   ├── adapters/
│   ├── api/
│   ├── database/
│   ├── evidence/
│   ├── models/
│   ├── security/
│   ├── services/
│   ├── workers/
│   └── main.py
├── docs/
│   └── screenshots/
├── logs/
├── scripts/
├── tests/
│   └── fixtures/
├── .env.example
├── .gitignore
├── pytest.ini
├── requirements.txt
├── sample_request.json
├── TEST_RESULTS.txt
└── README.mdtext
```

**Windows:**
For Windows Security log collection, open PowerShell using **Run as administrator** under the authorized project account.

Navigate to the project directory:

```powershell
cd C:\Users\anush\OneDrive\Desktop\UAS_Project
```

Start the application:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**Linux:**

Run the application using the configured Python virtual environment and the permissions required by the selected audit evidence source.

Application URL:

```text
http://127.0.0.1:8000
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

## 6. API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/v1/user-attributions` | Submit an attribution investigation |
| GET | `/v1/user-attributions/{attribution_id}` | Retrieve an attribution result |
| GET | `/health/live` | Check application liveness |
| GET | `/health/ready` | Check application readiness |

API authentication uses the `X-API-Key` request header on protected endpoints.

### Example Health Checks

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health/live

Invoke-RestMethod http://127.0.0.1:8000/health/ready
```

## 7. Evidence Investigation Workflow

The investigation workflow consists of:

1. Receive a file-attribution request.
2. Validate the request and authorized host.
3. Collect available operating-system evidence.
4. Normalize collected events.
5. Calculate evidence integrity digests.
6. Generate and verify signed evidence manifests.
7. Correlate file activity with available identity and login-session records.
8. Evaluate evidence trust and operation success.
9. Generate an attribution result.
10. Store and retrieve the investigation result through the API.

The system supports conservative attribution outcomes:

- **VERIFIED:** Required evidence satisfies the configured verification conditions.
- **PARTIAL:** Some investigation information is available, but verification is incomplete.
- **UNKNOWN:** Available evidence is insufficient to establish attribution.

The system is designed to avoid claiming verified attribution when the supporting evidence is insufficient.

## 8. Security Features

### API Authentication
API-key authentication protects relevant API endpoints.

### Host Authorization
Configured host IDs restrict which hosts are authorized to submit requests.

### Evidence Integrity
SHA-256 digests are used to detect changes to collected evidence data.

### Digital Evidence Signing
Ed25519 cryptographic signatures are used to sign and verify evidence manifests.

### Manifest Persistence
Signed evidence manifests are stored in SQLite and can be reloaded across service instances.

### Evidence Trust Validation
The validation layer checks evidence provenance, integrity, manifest consistency, signatures, and collector trust conditions.

### Background Job Recovery
The worker layer tracks attribution jobs and supports recovery of interrupted jobs.

## 9. Running Automated Tests

Run the complete test suite:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

### Latest Verified Test Result

```text
138 passed in 1.32s
```

The test suite covers evidence adapters, signing, validation, collector trust, investigation, background processing, and integration scenarios.

This result represents the current local automated test suite. It does not establish production readiness or complete real-world operating-system compatibility.

The saved test output is available in `TEST_RESULTS.txt`.

## 10. Current Limitations

- A valid digital signature alone does not prove that the original operating-system event is authentic.
- Independent Linux collector approval requires an independently verified public-key fingerprint before the collector can be treated as trusted.
- Production-grade signing-key management requires additional controls.
- A file write-access event does not independently prove that file contents changed.
- Linux evidence collection has been live-tested on Ubuntu 24.04.5. Persistent audit rules are configured for the tested file path and write syscalls. Audit events are forwarded over TLS to a separate central Linux audit server, and the UAS collector can retrieve central records over SSH. Local records take precedence when the same native audit event is present in both sources. The central server uses protected audit-log storage and daily SHA-256 checkpoints; checkpoint signatures are generated with Ed25519 and independently verified. These controls improve tamper detection and evidence preservation but do not prove the authenticity of every original operating-system event. Linux records therefore remain conservatively marked as not independently integrity-verified. Compatibility across other Linux distributions and environments remains to be validated.
- Attribution may return `PARTIAL` or `UNKNOWN` when evidence is insufficient or untrusted.
- Production deployment requires additional security hardening, monitoring, and operational testing.

## 11. Future Enhancements

- Independent collector service deployment.
- Stronger collector authentication and enrollment.
- Production-grade key storage and rotation.
- Expanded Linux and Windows integration testing.
- Improved file-operation and login-session correlation.
- Enhanced audit reporting and investigation dashboards.
- Deployment and scalability improvements.

## 12. Project Status

**Current development status: Working prototype.**

- Core API and background processing implemented.
- Windows and Linux evidence collection components implemented.
- Evidence signing and manifest persistence implemented.
- Evidence validation and attribution workflows implemented.
- 138 automated tests passing in the latest local run.
- Security hardening and real-world validation remain ongoing.

## 13. Repository

GitHub: https://github.com/anu2342/User-Attribution-System

## Author

**Cybersecurity Engineering Project**

User Attribution System (UAS)
