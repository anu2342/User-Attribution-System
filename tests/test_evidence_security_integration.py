
import hashlib
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_security import EvidenceSecurityService
from app.services.evidence_validation import EvidenceValidator


def test_signed_evidence_reaches_validator():

    security_service = EvidenceSecurityService()

    raw_event_xml = (
        "<Event><System><EventID>4663</EventID></System></Event>"
    )

    record = NormalizedEvidenceRecord(
        evidence_id="UAS-INTEGRATION-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-TEST-001",
        timestamp=datetime.now(timezone.utc),
        host_id="HOST-WIN-001",
        boot_id=None,
        digest=hashlib.sha256(
            raw_event_xml.encode("utf-8")
        ).hexdigest(),
        provenance="Security integration test",
        collector_id="UAS-LOCAL-COLLECTOR",
        raw_event_xml=raw_event_xml,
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

    assert result.digest_verified is True
    assert result.manifest_verified is True
    assert result.collector_registered is True
    assert result.signature_verified is True

    assert result.independent_source_trusted is False
    assert result.valid is False
