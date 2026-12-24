from types import SimpleNamespace
from unittest.mock import Mock

from app.evidence.linux_provider import LinuxEvidenceProvider
from app.config import settings


def make_record():
    return SimpleNamespace(
        evidence_id="LINUX-100",
        integrity_verified=False,
        collector_manifest=None,
        collector_signature=None,
        collector_algorithm=None,
    )


def test_linux_provider_uses_linux_collector_identity():
    provider = LinuxEvidenceProvider(host_id="TEST-HOST")

    assert provider.adapter.collector_id == settings.linux_collector_id
    assert (
        provider.adapter.collection_key_id
        == settings.linux_collection_key_id
    )


def test_linux_provider_signs_records_and_keeps_integrity_unverified():
    security_service = Mock()

    signed = SimpleNamespace(
        manifest={"evidence_id": "LINUX-100"},
        signature="test-signature",
        algorithm="Ed25519",
    )
    security_service.sign_collector_manifest.return_value = signed

    provider = LinuxEvidenceProvider(
        host_id="TEST-HOST",
        security_service=security_service,
    )

    record = make_record()
    provider.collector.collect = Mock(return_value=["raw audit event"])
    provider.adapter.normalize = Mock(return_value=[record])

    records = provider._load_records()

    assert len(records) == 1
    assert record.collector_manifest == signed.manifest
    assert record.collector_signature == signed.signature
    assert record.collector_algorithm == "Ed25519"
    assert record.integrity_verified is False

    security_service.sign_collector_manifest.assert_called_once_with(record)


def test_linux_provider_does_not_sign_without_security_service():
    provider = LinuxEvidenceProvider(host_id="TEST-HOST")

    record = make_record()
    provider.collector.collect = Mock(return_value=["raw audit event"])
    provider.adapter.normalize = Mock(return_value=[record])

    records = provider._load_records()

    assert len(records) == 1
    assert record.integrity_verified is False
    assert record.collector_manifest is None
    assert record.collector_signature is None

