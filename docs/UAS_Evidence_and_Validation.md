# User Attribution System (UAS)
## Evidence and Validation Report

### 1. Purpose

This document records the testing evidence and validation results collected during the development of the User Attribution System (UAS).

It distinguishes successful software tests from operating-system evidence that still requires independent trust validation.

### 2. Automated Test Results

**Test command:**

```powershell
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

**Latest recorded result:**

```text
84 passed in 1.03s
```

The automated tests cover evidence adapters, digital signing, evidence validation, collector trust, investigation workflows, background processing, and integration scenarios.

This result applies to the local automated test suite. It does not establish production readiness or complete compatibility with every Windows and Linux environment.

### 3. Windows Security Event Collection

A Windows file-system auditing test was performed using the file:

```text
C:\UAS_Demo\test.txt
```

The test generated a Windows Security audit event.

**Recorded evidence details:**

| Field | Observed value |
|---|---|
| Event ID | 4663 |
| Event Record ID | 3019194 |
| Account | LAPTOP-LM168GIC\anush |
| File path | C:\UAS_Demo\test.txt |
| Process | Windows PowerShell |
| Access | WriteData, AppendData |
| Access mask | 0x6 |
| Logon ID | 0x4C5200 |

The event demonstrates that Windows recorded file access associated with the specified account and process.

**Important limitation:** Event 4663 records an access attempt against an audited object. It does not independently prove that file contents were successfully changed.

### 4. Evidence Integrity and Trust Validation

The collected evidence was checked using the UAS validation workflow.

**Recorded validation result:**

| Validation check | Result |
|---|---|
| Evidence digest verified | True |
| Manifest verified | True |
| Collector registered | True |
| Signature verified | True |
| Independent source trusted | False |
| Overall validation | False |

**Validation explanation:**

The digest, manifest, and digital signature checks succeeded. However, independent collection-source trust was not established.

A valid signature proves possession of the signing key and verifies the signed data. It does not, by itself, establish the authenticity of the original operating-system event.

The system therefore must not treat this evidence as independently trusted.

### 5. Attribution Safety

UAS uses conservative attribution outcomes:

- **VERIFIED:** Required evidence satisfies the configured verification conditions.
- **PARTIAL:** Some investigation information is available, but verification is incomplete.
- **UNKNOWN:** Available evidence is insufficient to establish attribution.

The Windows write-access event must not be treated as proof of a successful file modification or independently verified user attribution.

### 6. Current Validation Gaps

The following areas require further work:

1. Independent collector enrollment and trust validation.
2. Production-grade signing-key storage and rotation.
3. Additional real-world Windows evidence validation.
4. Linux audit collection validation on a real Linux environment.
5. Stronger correlation between file activity, user identity, and login sessions.

### 7. Conclusion

The UAS prototype has a functioning automated test suite and demonstrated Windows Security event collection.

The collected Windows event passed digest, manifest, and signature checks, but independent source trust was not established.

The project therefore preserves a distinction between cryptographic integrity, source authenticity, and verified user attribution.

**Project status:** Working prototype; further security validation and production hardening remain necessary.