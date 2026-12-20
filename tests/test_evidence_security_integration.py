
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_security import EvidenceSecurityService
from app.services.evidence_validation import EvidenceValidator


def test_signed_evidence_reaches_validator():

    security_service = EvidenceSecurityService()

    record = NormalizedEvidenceRecord(
        evidence_id="UAS-INTEGRATION-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-TEST-001",
        timestamp=datetime.now(timezone.utc),
        host_id="HOST-WIN-001",
        boot_id=None,
        digest="a" * 64,
        provenance="Security integration test",
        collector_id="UAS-LOCAL-COLLECTOR",
    )

    signed = security_service.sign_evidence(record)

    validator = EvidenceValidator(
        trusted_public_key_pem=security_service.public_key_pem,
        signed_manifests=security_service.signed_manifests,
        collector_registry=security_service.collector_registry,
    )

    result = validator.validate(record)

    assert signed.manifest["evidence_id"] == record.evidence_id
    assert security_service.verify_signature(signed) is True
    assert result.valid is False

    assert any(
        "independent collection trust validation"
        in reason.lower()
        or "collector" in reason.lower()
        for reason in result.reasons
    )
