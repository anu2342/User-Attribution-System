
import pytest

from app.security.collector_trust import CollectorTrustRegistry
from app.security.evidence_signing import EvidenceSigningService



def create_signed_manifest(private_key, collector_id="COLLECTOR-WIN-001"):
    manifest = EvidenceSigningService.create_manifest(
        evidence_id="WIN-4663-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-001",
        host_id="HOST-WIN-001",
        timestamp="2026-12-19T10:00:00+00:00",
        digest="a" * 64,
        provenance="Windows Security Event Log",
        collector_id=collector_id,
    )

    return EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )



def setup_registry():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    registry = CollectorTrustRegistry()

    registry.register_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-001",
        public_key_pem=public_key,
    )

    return registry, private_key


def test_register_collector():
    registry, _ = setup_registry()

    registration = registry.get_registration(
        "COLLECTOR-WIN-001"
    )

    assert registration is not None
    assert registration.host_id == "HOST-WIN-001"
    assert registration.active is True
    assert registration.fingerprint


def test_reject_duplicate_collector():
    registry, _ = setup_registry()

    registration = registry.get_registration(
        "COLLECTOR-WIN-001"
    )

    with pytest.raises(ValueError):
        registry.register_collector(
            collector_id="COLLECTOR-WIN-001",
            host_id="HOST-WIN-001",
            public_key_pem=registration.public_key_pem,
        )


def test_verify_registered_collector():
    registry, private_key = setup_registry()

    signed = create_signed_manifest(private_key)

    result = registry.verify_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-001",
        signed_manifest=signed,
    )

    assert result.trusted is True
    assert result.reasons == []


def test_reject_unknown_collector():
    registry, private_key = setup_registry()

    signed = create_signed_manifest(private_key)

    result = registry.verify_collector(
        collector_id="UNKNOWN-COLLECTOR",
        host_id="HOST-WIN-001",
        signed_manifest=signed,
    )

    assert result.trusted is False
    assert "Collector is not registered" in result.reasons


def test_reject_host_identity_mismatch():
    registry, private_key = setup_registry()

    signed = create_signed_manifest(private_key)

    result = registry.verify_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-OTHER",
        signed_manifest=signed,
    )

    assert result.trusted is False
    assert "Collector host identity mismatch" in result.reasons


def test_reject_revoked_collector():
    registry, private_key = setup_registry()

    assert registry.revoke_collector(
        "COLLECTOR-WIN-001"
    ) is True

    signed = create_signed_manifest(private_key)

    result = registry.verify_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-001",
        signed_manifest=signed,
    )

    assert result.trusted is False
    assert "Collector registration is revoked" in result.reasons


def test_reject_invalid_signature():
    registry, _ = setup_registry()

    other_private_key, _ = (
        EvidenceSigningService.generate_key_pair()
    )

    signed = create_signed_manifest(other_private_key)

    result = registry.verify_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-001",
        signed_manifest=signed,
    )

    assert result.trusted is False
    assert (
        "Collector evidence signature verification failed"
        in result.reasons
    )


def test_reject_empty_collector_id():
    registry = CollectorTrustRegistry()

    _, public_key = EvidenceSigningService.generate_key_pair()

    with pytest.raises(ValueError):
        registry.register_collector(
            collector_id="",
            host_id="HOST-WIN-001",
            public_key_pem=public_key,
        )

def test_reject_manifest_signed_for_different_collector():
    registry, private_key = setup_registry()

    signed = create_signed_manifest(
        private_key,
        collector_id="COLLECTOR-OTHER",
    )

    result = registry.verify_collector(
        collector_id="COLLECTOR-WIN-001",
        host_id="HOST-WIN-001",
        signed_manifest=signed,
    )

    assert result.trusted is False
    assert (
        "Signed manifest collector identity mismatch"
        in result.reasons
    )
