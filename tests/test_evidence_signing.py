
from dataclasses import replace

import pytest

from app.security.evidence_signing import (
    EvidenceSigningService,
)


@pytest.fixture
def signing_setup():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    manifest = EvidenceSigningService.create_manifest(
        evidence_id="WIN-TEST-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-001",
        host_id="HOST-WIN-001",
        timestamp="2026-12-19T15:39:23Z",
        digest="a" * 64,
        provenance="Windows Security Event Log",
    )

    return private_key, public_key, manifest


def test_valid_signature_is_verified(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        public_key,
    ) is True


def test_modified_manifest_fails_verification(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    modified_manifest = dict(signed.manifest)
    modified_manifest["host_id"] = "ATTACKER-HOST"

    tampered = replace(
        signed,
        manifest=modified_manifest,
    )

    assert EvidenceSigningService.verify_manifest(
        tampered,
        public_key,
    ) is False


def test_wrong_public_key_fails_verification(signing_setup):
    private_key, _, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    _, wrong_public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        wrong_public_key,
    ) is False


def test_invalid_signature_fails_verification(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    tampered = replace(
        signed,
        signature="invalid-signature",
    )

    assert EvidenceSigningService.verify_manifest(
        tampered,
        public_key,
    ) is False


def test_invalid_manifest_digest_is_rejected():
    with pytest.raises(ValueError):
        EvidenceSigningService.create_manifest(
            evidence_id="WIN-TEST-002",
            source="WINDOWS_SECURITY",
            native_record_id="4663-002",
            host_id="HOST-WIN-001",
            timestamp="2026-12-19T15:39:23Z",
            digest="invalid",
            provenance="Windows Security Event Log",
        )


def test_unsupported_signature_algorithm_is_rejected(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    unsupported = replace(
        signed,
        algorithm="RSA",
    )

    assert EvidenceSigningService.verify_manifest(
        unsupported,
        public_key,
    ) is False


def test_matching_ed25519_key_pair():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.keys_match(
        private_key,
        public_key,
    ) is True


def test_mismatched_ed25519_key_pair():
    private_key, _ = (
        EvidenceSigningService.generate_key_pair()
    )

    _, wrong_public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.keys_match(
        private_key,
        wrong_public_key,
    ) is False


def test_invalid_ed25519_key_pair():
    _, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.keys_match(
        "invalid-private-key",
        public_key,
    ) is False

from dataclasses import replace

import pytest

from app.security.evidence_signing import (
    EvidenceSigningService,
)


@pytest.fixture
def signing_setup():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    manifest = EvidenceSigningService.create_manifest(
        evidence_id="WIN-TEST-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-001",
        host_id="HOST-WIN-001",
        timestamp="2026-12-19T15:39:23Z",
        digest="a" * 64,
        provenance="Windows Security Event Log",
    )

    return private_key, public_key, manifest


def test_valid_signature_is_verified(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        public_key,
    ) is True


def test_modified_manifest_fails_verification(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    modified_manifest = dict(signed.manifest)
    modified_manifest["host_id"] = "ATTACKER-HOST"

    tampered = replace(
        signed,
        manifest=modified_manifest,
    )

    assert EvidenceSigningService.verify_manifest(
        tampered,
        public_key,
    ) is False


def test_wrong_public_key_fails_verification(signing_setup):
    private_key, _, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    _, wrong_public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        wrong_public_key,
    ) is False


def test_invalid_signature_fails_verification(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    tampered = replace(
        signed,
        signature="invalid-signature",
    )

    assert EvidenceSigningService.verify_manifest(
        tampered,
        public_key,
    ) is False


def test_invalid_manifest_digest_is_rejected():
    with pytest.raises(ValueError):
        EvidenceSigningService.create_manifest(
            evidence_id="WIN-TEST-002",
            source="WINDOWS_SECURITY",
            native_record_id="4663-002",
            host_id="HOST-WIN-001",
            timestamp="2026-12-19T15:39:23Z",
            digest="invalid",
            provenance="Windows Security Event Log",
        )


def test_unsupported_signature_algorithm_is_rejected(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    unsupported = replace(
        signed,
        algorithm="RSA",
    )

    assert EvidenceSigningService.verify_manifest(
        unsupported,
        public_key,
    ) is False


def test_matching_ed25519_key_pair():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.keys_match(
        private_key,
        public_key,
    ) is True


def test_mismatched_ed25519_key_pair():
    private_key, _ = (
        EvidenceSigningService.generate_key_pair()
    )

    _, wrong_public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.keys_match(
        private_key,
        wrong_public_key,
    ) is False


def test_invalid_ed25519_key_pair():
    _, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.keys_match(
        "invalid-private-key",
        public_key,
    ) is False
from dataclasses import replace

import pytest

from app.security.evidence_signing import (
    EvidenceSigningService,
)


@pytest.fixture
def signing_setup():
    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    manifest = EvidenceSigningService.create_manifest(
        evidence_id="WIN-TEST-001",
        source="WINDOWS_SECURITY",
        native_record_id="4663-001",
        host_id="HOST-WIN-001",
        timestamp="2026-12-19T15:39:23Z",
        digest="a" * 64,
        provenance="Windows Security Event Log",
    )

    return private_key, public_key, manifest


def test_valid_signature_is_verified(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        public_key,
    ) is True


def test_modified_manifest_fails_verification(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    modified_manifest = dict(signed.manifest)
    modified_manifest["host_id"] = "ATTACKER-HOST"

    tampered = replace(
        signed,
        manifest=modified_manifest,
    )

    assert EvidenceSigningService.verify_manifest(
        tampered,
        public_key,
    ) is False


def test_wrong_public_key_fails_verification(signing_setup):
    private_key, _, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    _, wrong_public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    assert EvidenceSigningService.verify_manifest(
        signed,
        wrong_public_key,
    ) is False


def test_invalid_signature_fails_verification(signing_setup):
    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    tampered = replace(
        signed,
        signature="invalid-signature",
    )

    assert EvidenceSigningService.verify_manifest(
        tampered,
        public_key,
    ) is False


def test_invalid_manifest_digest_is_rejected():
    with pytest.raises(ValueError):
        EvidenceSigningService.create_manifest(
            evidence_id="WIN-TEST-002",
            source="WINDOWS_SECURITY",
            native_record_id="4663-002",
            host_id="HOST-WIN-001",
            timestamp="2026-12-19T15:39:23Z",
            digest="invalid",
            provenance="Windows Security Event Log",
        )

def test_unsupported_signature_algorithm_is_rejected(signing_setup):
    from dataclasses import replace

    private_key, public_key, manifest = signing_setup

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    unsupported = replace(
        signed,
        algorithm="RSA",
    )

    assert EvidenceSigningService.verify_manifest(
        unsupported,
        public_key,
    ) is False
