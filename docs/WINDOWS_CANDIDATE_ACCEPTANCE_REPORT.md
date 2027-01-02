# Windows Live Candidate Attribution Acceptance Report

## Validation Details

- Date: 2 January 2027
- Implementation commit: d0fc156
- Host: HOST-WIN-001
- Regression tests: 383 passed
- Previous CI run: 53282213497
- Validation method: Live Windows operations and actual REST API
- Evidence sources: Windows Security and signed NTFS USN Journal
- Security collector records: 30
- Signed USN capture records: 57

## Live Acceptance Results

| Operation | Security Evidence | Status | Attribution | Latency |
|---|---|---|---|---|
| CREATED | WIN-3220765 | PARTIAL | UNKNOWN | 1055.59 ms |
| MODIFIED | WIN-3220773 | PARTIAL | UNKNOWN | 1041.11 ms |
| METADATA_CHANGED | WIN-3220774 | PARTIAL | UNKNOWN | 1042.69 ms |
| RENAMED | WIN-3220775 | PARTIAL | UNKNOWN | 1041.45 ms |

All four live candidate acceptance scenarios passed.

## Security Validation

For each candidate:

- Integrity verification passed.
- Digest verification passed.
- Manifest verification passed.
- Collector registration verification passed.
- Cryptographic signature verification passed.
- Independent source trust validation passed.
- Relevant actor candidate was returned.
- Signed USN operation corroboration was returned.
- Top-level verified actor, login account and session remained null.
- Top-level independent source trust remained false.

## Performance

- Mean API cycle latency: 1045.21 ms
- Minimum latency: 1041.11 ms
- Maximum latency: 1055.59 ms
- Sample count: 4
- Measurements include client polling.
- These are sequential acceptance timings, not concurrent load tests.

## Evidence Traceability

Live Security evidence:
- WIN-3220765
- WIN-3220773
- WIN-3220774
- WIN-3220775

Supporting login evidence:
- WIN-3217043

NTFS object identity:
- Volume: 979f4cda-426e-4f63-a945-3b47cccdef47
- Object: 0000000000000000002500000003ad5d

The live acceptance output is retained on the Windows host:

C:\ProgramData\UAS-USN-Collector\logs\windows_candidate_api_results.json

## Known Limitations

- Candidate attribution does not establish verified causal attribution.
- Security access records lack independently bound NTFS object identity.
- USN evidence does not identify the responsible actor.
- Rename corroboration does not independently establish full paths.
- Candidate session evidence references require further refinement.
- Metadata and rename results contain a legacy write-access limitation.
- Stronger causal operation evidence is required for VERIFIED attribution.
- Windows Security collector runtime hardening remains pending.

## Conclusion

Windows live candidate attribution acceptance passed for all four
tested operations. The verified actor trust boundary was preserved.

This completes the candidate acceptance batch, not all outstanding
UAS production requirements.
