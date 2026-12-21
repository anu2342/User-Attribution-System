import hashlib
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_signing import EvidenceSigningService
from app.security.collector_trust import CollectorTrustRegistry
from app.services.evidence_validation import EvidenceValidator


def test_collector_signed_evidence_reaches_validator():
    raw_event_xml = (
        "<Event><System><EventID>4663</EventID></System></Event>"
    )

    private_key_pem, public_key_pem = (
        EvidenceSigningService.generate_key_pair()
    )

    record = NormalizedEvidenceRecord(
        raw_event_xml=raw_event_xml,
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
    )

    manifest = EvidenceSigningService.create_manifest(
        evidence_id=record.evidence_id,
        source=record.source,
        native_record_id=record.native_record_id,
        host_id=record.host_id,
        timestamp=record.timestamp.isoformat(),
        digest=record.digest,
        provenance=record.provenance,
        collector_id=record.collector_id,
    )

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key_pem,
    )

    approved_fingerprint = EvidenceSigningService.fingerprint(
        public_key_pem
    )

    registry = CollectorTrustRegistry(
        approved_fingerprint=approved_fingerprint
    )

    registry.register_collector(
        collector_id=record.collector_id,
        host_id=record.host_id,
        public_key_pem=public_key_pem,
    )

    validator = EvidenceValidator(
        signed_manifests={record.evidence_id: signed},
        collector_registry=registry,
    )

    result = validator.validate(record)

    assert result.digest_verified is True
    assert result.manifest_verified is True
    assert result.collector_registered is True
    assert result.signature_verified is True
    assert result.independent_source_trusted is True
    assert result.valid is True
    assert result.reasons == []