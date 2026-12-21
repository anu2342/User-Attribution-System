
from app.config import settings
from app.database.manifests import (
    initialize_manifest_database,
    save_manifest,
    load_all_manifests,
)
from app.security.evidence_signing import (
    EvidenceSigningService,
    SignedEvidenceManifest,
)
from app.security.collector_trust import CollectorTrustRegistry


class EvidenceSecurityService:

    def __init__(self):
        private_path = settings.signing_private_key_path
        public_path = settings.signing_public_key_path
        collector_private_path = settings.collector_private_key_path
        collector_public_path = settings.collector_public_key_path

        for path, label in (
            (private_path, "UAS service private key"),
            (public_path, "UAS service public key"),
            (collector_private_path, "Collector private key"),
            (collector_public_path, "Collector public key"),
        ):
            if not path.is_file():
                raise FileNotFoundError(f"{label} not found: {path}")

        self.private_key_pem = private_path.read_text(encoding="utf-8")
        self.public_key_pem = public_path.read_text(encoding="utf-8")
        self.collector_private_key_pem = (
            collector_private_path.read_text(encoding="utf-8")
        )
        self.collector_public_key_pem = (
            collector_public_path.read_text(encoding="utf-8")
        )

        initialize_manifest_database()
        self.collector_registry = CollectorTrustRegistry(persist=True)

        registration = self.collector_registry.get_registration(
            settings.collector_id
        )

        if registration is None:
            raise RuntimeError("Windows collector is not registered")

        expected_fingerprint = EvidenceSigningService.fingerprint(
            self.collector_public_key_pem
        )

        if registration.fingerprint != expected_fingerprint:
            raise RuntimeError(
                "Registered collector key does not match configured collector key"
            )

        self.signed_manifests: dict[
            str, SignedEvidenceManifest
        ] = load_all_manifests()

    def sign_evidence(self, record):
        if not record.digest:
            raise ValueError(
                "Cannot sign evidence without an integrity digest"
            )

        if record.collector_id != settings.collector_id:
            raise ValueError("Evidence collector identity mismatch")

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
            self.collector_private_key_pem,
        )

        save_manifest(signed)
        self.signed_manifests[record.evidence_id] = signed

        return signed

    def sign_service_manifest(self, manifest):
        return EvidenceSigningService.sign_manifest(
            manifest,
            self.private_key_pem,
        )

    def verify_signature(self, signed):
        return EvidenceSigningService.verify_manifest(
            signed,
            self.collector_public_key_pem,
        )
