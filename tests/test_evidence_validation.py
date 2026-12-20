
import hashlib
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_signing import EvidenceSigningService
from app.security.collector_trust import CollectorTrustRegistry
from app.services.evidence_validation import EvidenceValidator


RAW_XML = (
    "<Event><System><EventID>4663</EventID></System></Event>"
)

VALID_DIGEST = hashlib.sha256(
    RAW_XML.encode("utf-8")
).hexdigest()


def make_record(**overrides):
    values = {
        "evidence_id": "EVIDENCE-001",
        "source": "WINDOWS_SECURITY",
        "native_record_id": "4663-001",
        "timestamp": datetime.now(timezone.utc),
        "host_id": "HOST-WIN-001",
        "boot_id": None,
        "digest": VALID_DIGEST,
        "provenance": "Parsed Windows Security Event",
        "raw_event_xml": RAW_XML,
    }

    values.update(overrides)
    return NormalizedEvidenceRecord(**values)


def make_trusted_setup(manifest_collector_id="COLLECTOR-WIN-001"):
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    record = make_record(
        collector_id="COLLECTOR-WIN-001"
    )

    manifest = EvidenceSigningService.create_manifest(
        evidence_id=record.evidence_id,
        source=record.source,
        native_record_id=record.native_record_id,
        host_id=record.host_id,
        timestamp=record.timestamp.isoformat(),
        digest=record.digest,
        provenance=record.provenance,
        collector_id=manifest_collector_id,
    )

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    registry = CollectorTrustRegistry()

    registry.register_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-001",
        public_key_pem=public_key,
    )

    return record, registry, signed


def test_validator_rejects_synthetic_evidence():
    record = make_record(source="SYNTHETIC_TEST_FIXTURE")

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert "Synthetic evidence is not trusted" in result.reasons


def test_validator_rejects_missing_digest():
    record = make_record(digest=None)

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert "Evidence integrity digest is missing" in result.reasons


def test_validator_fails_closed_without_independent_validation():
    record = make_record()

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert result.evidence_id == "EVIDENCE-001"
    assert result.reasons


def test_validator_rejects_tampered_xml():
    record = make_record(
        raw_event_xml=RAW_XML + " TAMPERED"
    )

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert (
        "Evidence integrity digest does not match original XML"
        in result.reasons
    )


def test_validator_rejects_missing_original_xml():
    record = make_record(raw_event_xml=None)

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert (
        "Original event XML is missing; digest cannot be verified"
        in result.reasons
    )


def test_validator_rejects_matching_digest_without_independent_trust():
    record = make_record()

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert any(
        "independent collection trust validation is not implemented"
        in reason
        for reason in result.reasons
    )


def test_validator_rejects_missing_provenance():
    record = make_record(provenance=None)

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert "Evidence provenance is missing" in result.reasons


def test_validator_rejects_missing_native_record_id():
    record = make_record(native_record_id=None)

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert "Native operating system record ID is missing" in result.reasons


def test_validator_rejects_missing_host_identity():
    record = make_record(host_id=None)

    result = EvidenceValidator().validate(record)

    assert result.valid is False
    assert "Host identity is missing" in result.reasons


def test_validator_checks_registered_collector():
    record, registry, signed = make_trusted_setup()

    validator = EvidenceValidator(
        signed_manifests={record.evidence_id: signed},
        collector_registry=registry,
    )

    result = validator.validate(record)

    assert result.valid is False
    assert (
        "Signature verified, but independent collection "
        "source trust is not fully established"
        in result.reasons
    )
    assert "Collector is not registered" not in result.reasons


def test_validator_rejects_unknown_collector():
    record, _, signed = make_trusted_setup()

    empty_registry = CollectorTrustRegistry()

    validator = EvidenceValidator(
        signed_manifests={record.evidence_id: signed},
        collector_registry=empty_registry,
    )

    result = validator.validate(record)

    assert result.valid is False
    assert "Collector is not registered" in result.reasons


def test_validator_rejects_revoked_collector():
    record, registry, signed = make_trusted_setup()

    registry.revoke_collector("COLLECTOR-WIN-001")

    validator = EvidenceValidator(
        signed_manifests={record.evidence_id: signed},
        collector_registry=registry,
    )

    result = validator.validate(record)

    assert result.valid is False
    assert "Collector registration is revoked" in result.reasons


def test_validator_rejects_signed_collector_id_mismatch():
    record, registry, signed = make_trusted_setup(
        manifest_collector_id="COLLECTOR-OTHER"
    )

    validator = EvidenceValidator(
        signed_manifests={record.evidence_id: signed},
        collector_registry=registry,
    )

    result = validator.validate(record)

    assert result.valid is False
    assert (
        "Signed manifest collector identity mismatch"
        in result.reasons
    )
