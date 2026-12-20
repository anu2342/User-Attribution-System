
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

        if not private_path.is_file():
            raise FileNotFoundError(
                f"Signing private key not found: {private_path}"
            )

        if not public_path.is_file():
            raise FileNotFoundError(
                f"Signing public key not found: {public_path}"
            )

        self.private_key_pem = private_path.read_text(
            encoding="utf-8"
        )

        self.public_key_pem = public_path.read_text(
            encoding="utf-8"
        )

        initialize_manifest_database()

        self.collector_registry = CollectorTrustRegistry()

        self.signed_manifests: dict[
            str, SignedEvidenceManifest
        ] = load_all_manifests()

    def sign_evidence(self, record):
        if not record.digest:
            raise ValueError(
                "Cannot sign evidence without an integrity digest"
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
            self.private_key_pem,
        )

        save_manifest(signed)
        self.signed_manifests[record.evidence_id] = signed

        return signed

    def verify_signature(self, signed):
        return EvidenceSigningService.verify_manifest(
            signed,
            self.public_key_pem,
        )
