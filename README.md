# User Attribution System (UAS)

**A Python-based cybersecurity investigation system for correlating operating-system file activity with user identities and login sessions.**

## 1. Project Overview

The User Attribution System (UAS) is an API-driven cybersecurity project designed to investigate file activity and correlate available operating-system security evidence with user accounts and sessions.

The system collects, normalizes, correlates, and evaluates evidence to produce structured attribution results with supporting evidence and explicit limitations.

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
| Python 3.11 | Core development |
| FastAPI | REST API |
| Pydantic | Data validation |
| SQLite | Job and evidence-manifest storage |
| Pytest | Automated testing |
| Psutil | System information |
| Cryptography | Ed25519 digital signatures |
| Windows Security Logs | Windows evidence collection |
| Linux Audit Logs | Linux evidence collection |

## 3. System Architecture

The project follows a modular architecture.

1. **API Layer:** Receives and authenticates investigation requests.
2. **Evidence Collection Layer:** Collects available Windows and Linux security evidence.
3. **Adapter Layer:** Normalizes operating-system-specific event records.
4. **Correlation Layer:** Connects related file activity, identity, and session evidence.
5. **Evidence Validation Layer:** Checks evidence integrity, manifests, signatures, and trust conditions.
6. **Attribution Layer:** Determines the available attribution result.
7. **Worker Layer:** Processes background jobs and handles interrupted jobs.
8. **Database Layer:** Stores job information and signed evidence manifests.

## 4. Project Structure

```text
UAS_Project/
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
├── scripts/
│   └── generate_signing_keys.py
├── tests/
├── .env.example
├── .gitignore
├── pytest.ini
├── requirements.txt
└── README.md
```

## 5. Installation and Setup

### Prerequisites

- Python 3.11
- Git
- Windows or Linux environment
- PowerShell on Windows or a Linux terminal

### Step 1: Clone the Repository

```bash
git clone https://github.com/anu2342/User-Attribution-System.git
cd User-Attribution-System
```

### Step 2: Create a Virtual Environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

### Step 4: Configure Environment Variables

Create a `.env` file in the project root using `.env.example` as a reference.

Example:

```env
UAS_API_KEY=replace-with-your-own-secret-api-key
UAS_ALLOWED_HOSTS=HOST-WIN-001
```

Use your own strong API key and configure authorized host IDs according to your environment.

Never commit `.env` files or private signing keys to GitHub.

## 6. Running the Application

Start the FastAPI server:

```powershell
uvicorn app.main:app --reload
```

The API will be available at:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

## 7. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Root endpoint |
| GET | `/health/live` | Application liveness |
| GET | `/health/ready` | Application readiness |
| POST | `/v1/user-attributions` | Submit an attribution request |
| GET | `/v1/user-attributions/{attribution_id}` | Retrieve an attribution result |

Protected endpoints require the configured API key in the `X-API-Key` request header.

## 8. Security Features

### API Authentication
API-key authentication protects the relevant API endpoints.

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
python -m pytest -q
```

### Latest Verified Test Result

```text
84 passed in 0.81s
```

The test suite covers evidence adapters, signing, validation, collector trust, investigation, background processing, and integration scenarios.

This result represents the current local test suite; it does not establish production readiness or full real-world operating-system compatibility.

## 10. Current Limitations

- A valid digital signature alone does not prove that the original operating-system event is authentic.
- Independent collector enrollment and persistent collector trust management require further development.
- Production-grade signing-key management requires additional controls.
- A file write-access event does not independently prove that file contents changed.
- Linux evidence collection requires additional validation on a real Linux audit environment.
- Attribution may return `PARTIAL` or `UNKNOWN` when evidence is insufficient or untrusted.
- Production deployment requires additional security hardening, monitoring, and operational testing.

## 11. Future Enhancements

- Persistent collector registration and revocation.
- Stronger independent collector authentication.
- Production-grade key storage and rotation.
- Expanded Linux and Windows integration testing.
- Improved file-operation and login-session correlation.
- Enhanced audit reporting and investigation dashboards.
- Deployment and scalability improvements.

## 12. Project Status

**Current development status:** Working prototype.

- Core API and background processing implemented.
- Windows and Linux evidence collection components implemented.
- Evidence signing and manifest persistence implemented.
- Evidence validation and attribution workflows implemented.
- 84 automated tests passing in the latest local run.
- Security hardening and real-world validation remain ongoing.

## 13. Repository

GitHub: https://github.com/anu2342/User-Attribution-System

## Author

**Cybersecurity Engineering Project**

User Attribution System (UAS)

