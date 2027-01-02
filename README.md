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

The development environment has been tested with Python 3.11 and Python 3.12.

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
    G --> H["Windows Security Logs"]
    G --> I["Linux Audit Logs"]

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
    T --> U["Processing: COMPLETED / PARTIAL; Attribution: VERIFIED / AMBIGUOUS / UNKNOWN"]
```

## 4. Project Structure

```text
User-Attribution-System/
├── app/
│   ├── adapters/
│   │   ├── central_linux_collector.py
│   │   ├── linux_collector.py
│   │   ├── linux.py
│   │   ├── usn_collector.py
│   │   ├── usn_journal.py
│   │   ├── windows_collector.py
│   │   ├── windows_collector_worker.py
│   │   └── windows.py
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
└── README.md
```

## 5. Starting the Application

### Windows

For Windows Security log collection, open PowerShell using **Run as administrator** under the authorized project account.

Navigate to the project directory:

```powershell
cd C:\Path\To\User-Attribution-System
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Start the application:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Linux

Activate the Python virtual environment:

```bash
source .venv/bin/activate
```

Start the application:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Linux audit collection requires the configured audit evidence sources and appropriate permissions.

### Application URLs

Application:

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

Linux:

```bash
curl http://127.0.0.1:8000/health/live
curl http://127.0.0.1:8000/health/ready
```

Windows PowerShell:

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

### Processing Status

- **QUEUED:** The investigation request is waiting to be processed.
- **RUNNING:** The investigation is in progress.
- **COMPLETED:** Processing finished without reported limitations.
- **PARTIAL:** Processing finished with one or more limitations.
- **FAILED:** Processing failed.

### Attribution Outcomes

- **VERIFIED:** The configured attribution verification conditions are satisfied.
- **AMBIGUOUS:** Available evidence supports multiple possible attribution conclusions.
- **UNKNOWN:** Available evidence is insufficient to establish attribution.

Processing status and attribution outcome are separate fields. A result can have a `PARTIAL` processing status while its attribution outcome is `VERIFIED`, `AMBIGUOUS`, or `UNKNOWN`.

The system is designed to avoid claiming verified attribution when supporting evidence is insufficient.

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

A valid collector signature establishes the integrity of the signed collector manifest. It does not independently establish the authenticity of the original operating-system audit event.

### Central Linux Audit Comparison

The Linux evidence collection workflow supports comparison of local audit records with corresponding records forwarded to a central audit server.

This comparison can identify missing records and differences in selected event fields. It does not, by itself, prove that the central audit server or its stored logs are immutable.

### Background Job Recovery

The worker layer tracks attribution jobs and supports recovery of interrupted jobs.

## 9. Running Automated Tests

Activate the virtual environment before running tests.

Linux:

```bash
.venv/bin/pytest -q
```

Windows:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Latest Verified Test Results

Latest local test execution:

```text
138 passed in 1.16s
```

Cross-platform GitHub Actions verification:

- Ubuntu 24.04 / Python 3.11: PASSED
- Ubuntu 24.04 / Python 3.12: PASSED
- Debian 12: PASSED

Latest verified GitHub Actions run:

```text
53013907528
```

Latest verified CI commit:

```text
8413d63
```

The test suite covers evidence adapters, signing, validation, collector trust, investigation, background processing, and integration scenarios.

These results represent automated test execution. They do not establish production readiness or complete real-world operating-system compatibility.

Detailed test results are available in `TEST_RESULTS.txt`.

## 10. Current Limitations

- A valid digital signature alone does not prove that the original operating-system event is authentic.
- Linux audit event authenticity is not independently established by collector-manifest signing alone.
- Central audit comparison provides corroboration but does not independently prove central log immutability.
- A file write-access event does not independently prove that file contents changed.
- Write attribution uses observed PID and file-descriptor correlation, including modeled descriptor inheritance, duplication, `CLONE_FILES` shared tables, and `CLOSE_RANGE_UNSHARE` behavior. Descriptor reuse, unmodeled descriptor operations, or missing audit events can still limit correlation.
- Attribution may return `PARTIAL` or `UNKNOWN` when evidence is insufficient or untrusted.
- Production deployment requires additional security hardening, monitoring, and operational testing.
- Real-world compatibility must be validated on the intended Windows and Linux environments.

## 11. Future Enhancements

- Stronger independent validation of original operating-system evidence.
- Further improvements to collector authentication and enrollment.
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
- Linux central audit event comparison implemented.
- 138 automated tests passing in the latest local run.
- Ubuntu and Debian CI verification successful.
- Security hardening and real-world validation remain ongoing.

## 13. Repository

GitHub:

https://github.com/anu2342/User-Attribution-System

## Author

**Cybersecurity Engineering Project**

User Attribution System (UAS)


## Durable Job Recovery and REST Performance

- Maximum pending jobs: 100
- Concurrent leased jobs: 2
- Maximum execution attempts: 3
- Periodic expired lease recovery
- [Performance and Recovery Report](docs/REST_API_AND_RECOVERY_REPORT.md)
- [REST Benchmark](docs/REST_API_BENCHMARK.json)
- [Recovery Validation](docs/REST_RECOVERY_VALIDATION.json)
