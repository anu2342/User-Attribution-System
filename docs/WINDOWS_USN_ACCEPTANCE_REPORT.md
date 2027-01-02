# Windows USN Evidence — Live Acceptance Report

## 1. Validation Summary

- Validation date: 02 January 2027
- Implementation commit: 2f09838
- GitHub Actions run: 53280588222
- CI result: SUCCESS
- Automated regression baseline: 349 passed
- Windows Python runtime: 3.12.10
- Registered host: HOST-WIN-001
- Collector: UAS-USN-COLLECTOR-V2

## 2. Security Controls

- Protected collector code deployment.
- Protected Python runtime and dependencies.
- Administrator and SYSTEM directory permissions.
- Ed25519 collector key rotation.
- Previous collector registration revoked.
- Approved public key fingerprint validation.
- SHA-256 evidence digest verification.
- Signed capture boundaries.
- Stable NTFS volume, journal and file identity.
- Cross-host evidence rejection.
- Duplicate evidence ID rejection.
- Bounded evidence capture and ingestion.

## 3. Live Evidence Validation

| Validation | Result |
|---|---|
| Captured signed journal records | 93 |
| Verified Ed25519 signatures | 93 |
| Controlled file records | 10 |
| Digest validation | PASS |
| Capture boundary validation | PASS |
| Stable NTFS identity | PASS |
| Rename correlation | PASS |
| Application registry validation | PASS |
| Cross-host rejection | PASS |

Volume ID: 979f4cda-426e-4f63-a945-3b47cccdef47

Journal ID: 0x01da92c0f4a3377f

Controlled object ID: 0000000000000000000e0000001267db

## 4. Production REST API Acceptance

Actual Uvicorn server and production background worker
were used with signed live Windows USN evidence.

| Operation | POST | GET | Job Status | Attribution | Evidence Count | Latency ms |
|---|---|---|---|---|---:|---:|
| CREATED | 202 | 200 | PARTIAL | UNKNOWN | 3 | 1572.66 |
| MODIFIED | 202 | 200 | PARTIAL | UNKNOWN | 4 | 1045.16 |
| METADATA_CHANGED | 202 | 200 | PARTIAL | UNKNOWN | 2 | 1041.85 |
| RENAMED | 202 | 200 | PARTIAL | UNKNOWN | 2 | 1050.11 |

All four scenarios returned null actor, login account
and session, preserving the attribution trust boundary.

Mean observed API cycle latency: 1177.45 ms.

These four sequential measurements include polling
and do not constitute a concurrent-load benchmark.

## 5. Rename Evidence

Old-name USN: 20489129064

New-name USN: 20489129224

Both records were correlated using the same signed
volume, journal and stable NTFS object identity.

## 6. Known Limitations

- USN evidence establishes filesystem operations but
  does not independently establish the responsible actor.
- Full directory-path binding remains unverified.
- Capture completeness is not cryptographically proven.
- The protected Python runtime was copied from an
  existing installation, not independently attested.
- Application registry and configuration protection
  require further production hardening.
- Collector key rotation was validated in the Windows
  deployment environment.
- Scheduled USN collection has not been validated.
- Verified actor attribution for creation, modification,
  metadata changes and rename remains outstanding.
- Production concurrent-load testing remains outstanding.

## 7. Acceptance Conclusion

Live signed USN collection, cryptographic verification,
stable object correlation, application trust validation
and REST API evidence integration passed.

This acceptance applies to filesystem-operation
corroboration and safe UNKNOWN attribution, not complete
verified Windows user attribution.
