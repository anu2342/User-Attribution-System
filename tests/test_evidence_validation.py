import hashlib
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord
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