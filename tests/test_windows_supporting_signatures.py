
import hashlib
from types import SimpleNamespace

import pytest

from app.evidence.windows_provider import WindowsEvidenceProvider
from app.security.evidence_signing import EvidenceSigningService
from app.security.collector_trust import CollectorTrustRegistry


def make_setup():
    private, public = EvidenceSigningService.generate_key_pair()

    registry = CollectorTrustRegistry(
        approved_fingerprint=EvidenceSigningService.fingerprint(public)
    )

    registry.register_collector(
        collector_id="COLLECTOR-001",
        host_id="HOST-WIN-001",
        public_key_pem=public,
    )

    event = {
        "record_id": "5001",
        "timestamp": "2026-12-16T10:00:00Z",
        "collector_id": "COLLECTOR-001",
        "raw_xml": "<Event><System><EventID>4624</EventID></System></Event>",
    }

    manifest = EvidenceSigningService.create_manifest(
        evidence_id="WIN-5001",
        source="WINDOWS_SECURITY",
        native_record_id="5001",
        host_id="HOST-WIN-001",
        timestamp="2026-12-16T10:00:00+00:00",
        digest=hashlib.sha256(
            event["raw_xml"].encode()
        ).hexdigest(),
        provenance="Windows Security Event Log",
        collector_id="COLLECTOR-001",
    )

    signed = EvidenceSigningService.sign_manifest(manifest, private)

    provider = WindowsEvidenceProvider(
        host_id="HOST-WIN-001",
        security_service=SimpleNamespace(
            collector_registry=registry
        ),
    )

    return provider, event, {"WIN-5001": signed}


def test_valid_supporting_signature():
    provider, event, manifests = make_setup()
    provider._verify_original_event(event, manifests)


@pytest.mark.parametrize("field,value", [
    ("raw_xml", "<Event>Tampered</Event>"),
    ("record_id", "9999"),
    ("collector_id", "UNREGISTERED"),
])
def test_tampered_supporting_event_rejected(field, value):
    provider, event, manifests = make_setup()
    event[field] = value

    with pytest.raises(ValueError):
        provider._verify_original_event(event, manifests)


def test_missing_supporting_manifest_rejected():
    provider, event, manifests = make_setup()

    with pytest.raises(ValueError):
        provider._verify_original_event(event, {})


def test_cross_host_supporting_event_rejected():
    provider, event, manifests = make_setup()
    provider.host_id = "OTHER-HOST"

    with pytest.raises(ValueError):
        provider._verify_original_event(event, manifests)


def test_invalid_supporting_signature_rejected():
    provider, event, manifests = make_setup()

    signed = manifests["WIN-5001"]
    private, _ = EvidenceSigningService.generate_key_pair()

    manifests["WIN-5001"] = EvidenceSigningService.sign_manifest(
        signed.manifest, private
    )

    with pytest.raises(ValueError):
        provider._verify_original_event(event, manifests)


def test_missing_security_service_rejected():
    provider, event, manifests = make_setup()
    provider.security_service = None

    with pytest.raises(RuntimeError):
        provider._verify_original_event(event, manifests)


def test_tampered_timestamp_rejected():
    provider, event, manifests = make_setup()
    event["timestamp"] = "2026-12-17T10:00:00Z"

    with pytest.raises(ValueError, match="timestamp"):
        provider._verify_original_event(event, manifests)
