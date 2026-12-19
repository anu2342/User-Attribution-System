
import hashlib
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_signing import EvidenceSigningService


RAW_XML = (
    "<Event><System><EventID>4663</EventID></System></Event>"
)


def test_signed_manifest_matches_evidence_record():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    digest = hashlib.sha256(
        RAW_XML.encode("utf-8")
    ).hexdigest()

    timestamp = datetime.now(timezone.utc)

    record = NormalizedEvidenceRecord(
        evidence_id="WIN-SIGNED-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-001",
        timestamp=timestamp,
        host_id="HOST-WIN-001",
        boot_id=None,
        digest=digest,
        provenance="Windows Security Event Log",
        raw_event_xml=RAW_XML,
    )

    manifest = EvidenceSigningService.create_manifest(
        evidence_id=record.evidence_id,
        source=record.source,
        native_record_id=record.native_record_id,
        host_id=record.host_id,
        timestamp=record.timestamp.isoformat(),
        digest=record.digest,
        provenance=record.provenance,
    )

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        public_key,
    ) is True

    assert signed.manifest["evidence_id"] == record.evidence_id
    assert signed.manifest["digest"] == record.digest
    assert signed.manifest["host_id"] == record.host_id
