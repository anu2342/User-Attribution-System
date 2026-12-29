# User Attribution System (UAS)
## Evidence and Validation Report

### 1. Purpose

This document records the testing evidence and validation results collected during development of the User Attribution System (UAS).

It distinguishes software test results, cryptographic evidence integrity, operating-system evidence, and independently verified user attribution.

### 2. Automated Test Results

**Test command:**

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short -p no:cacheprovider
```

**Latest verified result:**

```text
109 passed in 3.30s
```

The automated tests cover evidence adapters, digital signing, evidence validation, collector trust, investigation workflows, background processing, and integration scenarios.

This result applies to the local automated test suite. It does not establish production readiness or complete compatibility with every Windows and Linux environment.

### 3. Windows Security Event Collection

A Windows file-system auditing demonstration was performed using:

```text
C:\UAS_Demo\UAS_FINAL_DEMO.txt
```

The demonstration collected Windows Security Event ID 4663.

**Latest recorded evidence:**

| Field | Observed value |
|---|---|
| Event ID | 4663 |
| Event Record ID | 3031836 |
| Account | LAPTOP-LM168GIC\anush |
| File path | C:\UAS_Demo\UAS_FINAL_DEMO.txt |
| Process | Windows PowerShell |
| Access | WriteData, AppendData |
| Access mask | 0x6 |
| Logon ID | 0x1DD17BF3 |

The event records write-access activity associated with the observed account and process.

**Important limitation:** Event 4663 records access to an audited object. It does not independently prove that file contents were successfully modified or establish that the observed process caused the filesystem change.

### 4. USN Journal Evidence

The demonstration also collected NTFS USN Journal evidence.

**Observed records:**

| USN | Reason |
|---|---|
| 19722565632 | Data extend |
| 19722565728 | Data extend, Close |

These records corroborate filesystem data changes associated with the demonstration.

**Important limitation:** USN Journal records do not independently identify the Windows account or process responsible for a filesystem change.

### 5. Evidence Integrity and Trust Validation

The evidence-validation workflow checks cryptographic integrity and collector trust.

A separately recorded validation scenario produced the following result:

| Validation check | Result |
|---|---|
| Evidence digest verified | True |
| Manifest verified | True |
| Collector registered | True |
| Signature verified | True |
| Independent source trusted | False |
| Overall validation | False |

The digest, manifest, and digital signature checks succeeded. However, independent collection-source trust was not established in that validation scenario.

A valid signature verifies signed data and possession of the signing key. It does not, by itself, establish the authenticity of the original operating-system event.

### 6. Final Live API Demonstration

The final live API request was submitted through the FastAPI service.

**Request details:**

| Field | Value |
|---|---|
| Event ID | UAS-LIVE-TEST-3031836-SESSION-04 |
| Attribution ID | 7f16075f-f51a-421c-a703-81365afde42e |
| Host ID | HOST-WIN-001 |
| File | C:\UAS_Demo\UAS_FINAL_DEMO.txt |
| HTTP response | 202 Accepted |
| Final status | PARTIAL |
| Attribution status | UNKNOWN |

**Evidence associated with the result:**

- Two independently validated USN records corroborating filesystem data changes.
- One Windows Security Event 4663 record.
- Observed candidate account: `anush`.
- Observed Windows logon session: `0x1dd17bf3`.

The service returned no verified top-level actor, login account, or session.

**Reason for the conservative result:**

The available evidence identifies a candidate account and matching Windows logon session. However, the Windows write-access evidence does not independently establish the cause of the filesystem change.

The service therefore correctly returns `PARTIAL` with attribution status `UNKNOWN`, rather than claiming verified responsibility.

### 7. Attribution Safety

UAS uses conservative attribution outcomes:

- **VERIFIED:** Required evidence satisfies the configured verification conditions.
- **PARTIAL:** Some investigation information is available, but verification is incomplete.
- **UNKNOWN:** Available evidence is insufficient to establish attribution.

Write-access evidence and filesystem-change evidence must not be treated as proof of a responsible actor without sufficient independent correlation.

### 8. Current Validation Gaps

The following areas require further work:

1. Independent collector enrollment and trust validation.
2. Production-grade signing-key storage and rotation.
3. Additional real-world Windows evidence validation.
4. Linux audit collection validation on a real Linux environment.
5. Stronger correlation between file activity, user identity, and login sessions.

### 9. Conclusion

The UAS prototype has a functioning automated test suite, demonstrated Windows Security event collection, evidence signing and validation components, USN Journal integration, and login-session correlation.

The final live demonstration successfully correlated Windows and filesystem evidence but did not establish independently verified responsibility for the modification.

The service correctly preserved the distinction between observed identity, cryptographic integrity, filesystem-change corroboration, source authenticity, and verified user attribution.

**Project status:** Working prototype; further independent security validation and production hardening remain necessary.

### 10. Repository

https://github.com/anu2342/User-Attribution-System
## Linux Live Evidence Verification

### Test environment
- Operating system: Ubuntu 24.04.5 LTS
- Audit service: auditd
- Collector: LinuxAuditCollector
- Adapter: LinuxAuditAdapter
- Signing algorithm: Ed25519
- Collector ID: UAS-LINUX-COLLECTOR-001
- Key ID: UAS-LINUX-KEY-001

### Live test
A temporary audit watch was configured for:

`/tmp/uas_live_test`

Two real file-operation events were generated and collected through the Linux audit collector.

### Evidence results

| Verification | Result |
|---|---|
| Live audit event collection | PASS |
| File creation detection | PASS |
| User identification | PASS |
| Login account identification | PASS |
| Session identification | PASS |
| SHA-256 digest generation | PASS |
| Manifest creation | PASS |
| Ed25519 signing | PASS |
| Signature verification | PASS |
| Manifest persistence | PASS |

### Evidence validation

Both live records passed digest verification and signed-manifest consistency checks.

However, independent collector trust was not established because the Linux collector was not independently registered and approved.

Validation result:

- `digest_verified`: True
- `manifest_verified`: True
- `collector_registered`: False
- `signature_verified`: False (registry trust verification)
- `independent_source_trusted`: False
- `valid`: False

This is an intentional security limitation. A valid cryptographic signature proves that the corresponding private key signed the manifest; it does not independently establish the authenticity of the original operating-system event or the collector's identity.

### Regression testing

Full test suite: **109 passed**.

### Conclusion

Linux live evidence collection, normalization, signing, manifest persistence, and cryptographic signature verification were demonstrated successfully.

The validation values above record the earlier collector-registry validation scenario. They must not be interpreted as proof that independent collector trust has since been established.

## Central Audit Collection and Integrity Protection

### Central audit retrieval

The Linux audit forwarding and central retrieval workflow was tested using two Ubuntu virtual machines:

- Source host: `abhi-VirtualBox`
- Central audit host: `uas-audit-server1`
- Forwarding: rsyslog over TLS
- Central log location: `/var/log/remote-audit/`
- Retrieval: SSH-based central audit log collection

A live retrieval test returned 14 records. The test file's creation and deletion events were present in the central records, with the observed actor, login account, and session information.

### Checkpoint integrity

A daily SHA-256 checkpoint workflow was configured on the central audit server. The checkpoint was signed using an Ed25519 private key retained on the Windows signing machine. The corresponding public key was used to verify the signature.

The 29 December 2026 checkpoint signature was independently verified successfully.

This demonstrates checkpoint integrity verification for the tested checkpoint. It does not, by itself, prove that every source event is authentic, that the collector is independently trusted, or that the audit infrastructure is immune to compromise.

### Current attribution result

A Linux live API test returned:

- API job status: `PARTIAL`
- Attribution status: `VERIFIED`
- Event: `LINUX-1798221659.554:3976447`
- Observed file operation: `MODIFIED`
- Operating-system principal: `root`
- Login account: `abhi`

`VERIFIED` refers to the attribution conclusion supported by the available evidence. `PARTIAL` indicates that the overall evidence set does not establish every independent trust requirement.

### Security limitations

The service deliberately distinguishes:

- Observed operating-system identity from originating login identity.
- Event digest and manifest integrity from source authenticity.
- Central log availability from independent collector trust.
- Filesystem-change corroboration from proof of the actor.
- A verified attribution conclusion from complete evidence coverage.

Independent collector approval and further production security validation remain necessary.

### Regression testing

Full test suite: **109 passed**.
