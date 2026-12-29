# User Attribution System (UAS)
## Project Demonstration Guide

### 1. Project Introduction

The User Attribution System (UAS) is a Python-based cybersecurity investigation platform that correlates operating-system file activity with available user identity and login-session evidence.

### 2. Technologies Used

- Python
- FastAPI
- Pydantic
- SQLite
- Pytest
- SHA-256
- Ed25519
- Windows Security Logs
- Linux Audit Logs

### 3. Application Startup

Start the application from the project root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open the API documentation:

http://127.0.0.1:8000/docs

### 4. Demonstration Sequence

1. Show the Swagger API documentation.
2. Demonstrate the application health endpoints.
3. Explain how an attribution request is submitted.
4. Explain Windows and Linux evidence collection components.
5. Demonstrate evidence digest and manifest validation.
6. Explain the VERIFIED, PARTIAL, and UNKNOWN attribution outcomes.
7. Show the automated test results.

### 5. Windows Evidence Demonstration

The project was tested using Windows Security Event ID 4663 for an audited file.

The recorded event included an account, file path, process information, and file access information.

A write-access event alone does not prove that file contents were successfully modified.

### 6. Evidence Trust Demonstration

The recorded evidence validation result was:

- Digest verified: True
- Manifest verified: True
- Collector registered: True
- Signature verified: True
- Independent source trusted: False
- Overall validation: False

This demonstrates the distinction between cryptographic integrity and independent source authenticity.

### 7. Automated Testing

The latest recorded local test result:

**109 passed**

This result applies to the current local automated test suite and does not establish production readiness.

### 8. Current Project Status

UAS is a working prototype. Further independent collector trust validation, production key management, Linux environment validation, and deployment hardening remain necessary.

### 9. Repository

https://github.com/anu2342/User-Attribution-System