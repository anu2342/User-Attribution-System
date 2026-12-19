# User Attribution System (UAS)

A Python-based User Attribution System designed to investigate file activity and correlate available operating-system evidence with user accounts and sessions.

## Project Overview

The UAS provides an API-driven workflow for investigating file activity and producing structured user-attribution results.

The system is designed to:
- Receive file-attribution investigation requests.
- Collect and normalize available Windows and Linux security evidence.
- Correlate evidence with user identities and sessions.
- Validate evidence digests and signed evidence manifests.
- Return structured attribution results with supporting evidence and limitations.
- Track background jobs and recover interrupted jobs.
- Protect API endpoints using API-key authentication and host authorization.

## Technology Stack

- Python 3.11
- FastAPI
- Pydantic
- SQLite
- Pytest
- Psutil
- Cryptography (Ed25519 evidence signing)

## Project Structure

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
├── tests/
├── .env.example
├── .gitignore
├── pytest.ini
├── requirements.txt
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd UAS_Project
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with your repository URL.

### 2. Create a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `.env` file in the project root using `.env.example` as a reference.

Configure:

```env
UAS_API_KEY=replace-with-your-own-secret
UAS_ALLOWED_HOSTS=HOST-WIN-001
```

Use a new, strong API key. Never publish `.env` or private signing keys.

## Run the Application

Start the API server:

```powershell
uvicorn app.main:app --reload
```

API base URL:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Root endpoint |
| GET | `/health/live` | Liveness check |
| GET | `/health/ready` | Readiness check |
| POST | `/v1/user-attributions` | Submit an attribution request |
| GET | `/v1/user-attributions/{attribution_id}` | Retrieve an attribution result |

Protected API requests require the configured API key in the `X-API-Key` header.

## Run Tests

Run the complete test suite:

```powershell
python -m pytest -q
```

Latest local test result:

**66 tests passed.**

## Security Considerations

- API-key authentication is used for protected endpoints.
- Host authorization restricts access to configured hosts.
- Evidence digest and signature validation are implemented.
- Ed25519 is used for evidence-manifest signing and verification.
- Attribution results include limitations when evidence is incomplete or untrusted.

## Current Limitations

- A valid signature alone does not establish that the original operating-system event is authentic.
- Independent collection-source trust and key-management controls require further implementation.
- A detected write-access event does not independently prove that file contents changed.
- Attribution may remain `PARTIAL` or `UNKNOWN` when supporting evidence is insufficient.
- Production deployment requires additional security hardening and validation.

## Project Status

The current implementation passes 66 automated tests locally.

This is an ongoing cybersecurity engineering project. Results should be interpreted according to the evidence and limitations reported by the system.

## Author

Cybersecurity Engineering Project — User Attribution System (UAS)
