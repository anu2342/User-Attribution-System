import hashlib
from datetime import datetime, timezone
from unittest.mock import patch

from app.config import settings
from app.database import manifests
from app.database.manifests import (
    initialize_manifest_database,
    load_manifest,
)
from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_security import LinuxEvidenceSecurityService
from app.security.evidence_signing import EvidenceSigningService


def test_linux_security_service_signs_and_saves_manifest(tmp_path):
    private_key, public_key = EvidenceSigningService.generate_key_pair()

    database_path = tmp_path / "linux_test_manifests.db"
    initialize_manifest_database(database_path)

    service = LinuxEvidenceSecurityService.__new__(
        LinuxEvidenceSecurityService
    )

    service.private_key_pem = private_key
    service.public_key_pem = public_key
    service.collector_public_key_pem = public_key
    service.signed_manifests = {}

    raw_event = (
        b"type=SYSCALL msg=audit(1798110000.123:100): "
        b"syscall=257 success=yes uid=1000"
    )

    record = NormalizedEvidenceRecord(
        evidence_id="LINUX-INTEGRATION-001",
        source="LINUX_AUDIT",
        native_record_id="100",
        timestamp=datetime.now(timezone.utc),
        host_id="TEST-LINUX-HOST",
        boot_id=None,
        digest=hashlib.sha256(raw_event).hexdigest(),
        provenance="Linux security integration test",
        collector_id=settings.linux_collector_id,
        collection_key_id=settings.linux_collection_key_id,
        raw_event_data=raw_event.decode("utf-8"),
    )

    original_save_manifest = manifests.save_manifest

    with patch(
        "app.database.manifests.save_manifest",
        side_effect=lambda signed: original_save_manifest(
            signed,
            database_path,
        ),
    ):
        signed = service.sign_collector_manifest(record)

    assert signed.algorithm == "Ed25519"

    assert EvidenceSigningService.verify_manifest(
        signed,
        service.public_key_pem,
    ) is True

    saved = load_manifest(record.evidence_id, database_path)

    assert saved is not None
    assert saved.manifest == signed.manifest
    assert saved.signature == signed.signature
    assert record.evidence_id in service.signed_manifests
    assert service.collector_public_key_pem == service.public_key_pem


def test_linux_signed_evidence_remains_untrusted_without_collector_registration(
    tmp_path,
):
    from app.security.collector_trust import CollectorTrustRegistry
    from app.services.evidence_validation import EvidenceValidator

    private_key, public_key = EvidenceSigningService.generate_key_pair()

    raw_event = (
        b"type=SYSCALL msg=audit(1798110000.123:101): "
        b"syscall=257 success=yes uid=1000"
    )

    record = NormalizedEvidenceRecord(
        evidence_id="LINUX-UNTRUSTED-001",
        source="LINUX_AUDIT",
        native_record_id="101",
        timestamp=datetime.now(timezone.utc),
        host_id="TEST-LINUX-HOST",
        boot_id=None,
        digest=hashlib.sha256(raw_event).hexdigest(),
        provenance="Linux security integration test",
        collector_id=settings.linux_collector_id,
        collection_key_id=settings.linux_collection_key_id,
        raw_event_data=raw_event.decode("utf-8"),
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
        private_key,
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        public_key,
    ) is True

    registry = CollectorTrustRegistry(persist=False)

    validator = EvidenceValidator(
        signed_manifests={
            record.evidence_id: signed,
        },
        collector_registry=registry,
    )

    result = validator.validate(record)

    assert result.digest_verified is True
    assert result.manifest_verified is True
    assert result.collector_registered is False
    assert result.signature_verified is False
    assert result.independent_source_trusted is False
    assert result.valid is False


def test_linux_evidence_remains_untrusted_even_with_registered_collector(monkeypatch):
    monkeypatch.delenv(
        "UAS_APPROVED_COLLECTOR_FINGERPRINTS",
        raising=False,
    )

    from app.security.collector_trust import CollectorTrustRegistry
    from app.services.evidence_validation import EvidenceValidator

    private_key, public_key = EvidenceSigningService.generate_key_pair()

    raw_event = (
        "type=SYSCALL msg=audit(1798110000.123:102): "
        "syscall=257 success=yes uid=1000"
    )

    record = NormalizedEvidenceRecord(
        evidence_id="LINUX-REGISTERED-001",
        source="LINUX_AUDIT",
        native_record_id="102",
        timestamp=datetime.now(timezone.utc),
        host_id="TEST-LINUX-HOST",
        boot_id=None,
        digest=hashlib.sha256(raw_event.encode("utf-8")).hexdigest(),
        provenance="Linux security integration test",
        collector_id=settings.linux_collector_id,
        collection_key_id=settings.linux_collection_key_id,
        raw_event_data=raw_event,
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

    signed = EvidenceSigningService.sign_manifest(manifest, private_key)

    registry = CollectorTrustRegistry(
        approved_fingerprint=EvidenceSigningService.fingerprint(public_key)
    )
    registry.register_collector(
        collector_id=record.collector_id,
        host_id=record.host_id,
        public_key_pem=public_key,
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
    assert result.independent_source_trusted is False
    assert result.valid is False
    assert any(
        "Original Linux audit event authenticity" in reason
        for reason in result.reasons
    )
