
import base64
import hashlib
import json

from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature # type: ignore
from cryptography.hazmat.primitives.asymmetric.ed25519 import ( # type: ignore
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import ( # type: ignore
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
)


@dataclass
class SignedEvidenceManifest:
    manifest: dict[str, Any]
    signature: str
    algorithm: str = "Ed25519"


class EvidenceSigningService:
    """
    Creates and verifies Ed25519 signatures for evidence manifests.

    The private key must be stored securely outside the evidence store.
    The public key can be distributed to independent verifiers.
    """

    @staticmethod
    def generate_key_pair() -> tuple[str, str]:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        private_bytes = private_key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )

        public_bytes = public_key.public_bytes(
            encoding=Encoding.PEM,
            format=PublicFormat.SubjectPublicKeyInfo,
        )

        return (
            private_bytes.decode("utf-8"),
            public_bytes.decode("utf-8"),
        )

    @staticmethod
    def _canonical_manifest(manifest: dict[str, Any]) -> bytes:
        return json.dumps(
            manifest,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    @classmethod
    def create_manifest(
        cls,
        *,
        evidence_id: str,
        source: str,
        native_record_id: str,
        host_id: str,
        timestamp: str,
        digest: str,
        provenance: str,
    ) -> dict[str, Any]:

        required_values = {
            "evidence_id": evidence_id,
            "source": source,
            "native_record_id": native_record_id,
            "host_id": host_id,
            "timestamp": timestamp,
            "digest": digest,
            "provenance": provenance,
        }

        if any(
            not isinstance(value, str) or not value.strip()
            for value in required_values.values()
        ):
            raise ValueError(
                "All evidence manifest fields must be non-empty strings"
            )

        if len(digest) != 64:
            raise ValueError("Evidence digest must be a SHA-256 hex digest")

        try:
            bytes.fromhex(digest)
        except ValueError as exc:
            raise ValueError("Evidence digest is not valid hexadecimal") from exc

        return {
            "schema_version": "1.0",
            **required_values,
        }

    @classmethod
    def sign_manifest(
        cls,
        manifest: dict[str, Any],
        private_key_pem: str,
    ) -> SignedEvidenceManifest:

        if not isinstance(manifest, dict):
            raise ValueError("Manifest must be a dictionary")

        private_key = (
            Ed25519PrivateKey.from_private_bytes
            if False
            else None
        )

        from cryptography.hazmat.primitives.serialization import ( # type: ignore
            load_pem_private_key,
        )

        key = load_pem_private_key(
            private_key_pem.encode("utf-8"),
            password=None,
        )

        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("The supplied private key is not Ed25519")

        payload = cls._canonical_manifest(manifest)
        signature = key.sign(payload)

        return SignedEvidenceManifest(
            manifest=manifest,
            signature=base64.b64encode(signature).decode("ascii"),
        )

    @classmethod
    def verify_manifest(
        cls,
        signed_manifest: SignedEvidenceManifest,
        public_key_pem: str,
    ) -> bool:

        if signed_manifest.algorithm != "Ed25519":
            return False

        try:
            from cryptography.hazmat.primitives.serialization import ( # type: ignore
                load_pem_public_key,
            )

            public_key = load_pem_public_key(
                public_key_pem.encode("utf-8")
            )

            if not isinstance(public_key, Ed25519PublicKey):
                return False

            signature = base64.b64decode(
                signed_manifest.signature,
                validate=True,
            )

            payload = cls._canonical_manifest(
                signed_manifest.manifest
            )

            public_key.verify(signature, payload)
            return True

        except (
            InvalidSignature,
            ValueError,
            TypeError,
        ):
            return False

    @staticmethod
    def fingerprint(public_key_pem: str) -> str:
        from cryptography.hazmat.primitives.serialization import ( # type: ignore
            load_pem_public_key,
        )

        public_key = load_pem_public_key(
            public_key_pem.encode("utf-8")
        )

        public_bytes = public_key.public_bytes(
            encoding=Encoding.DER,
            format=PublicFormat.SubjectPublicKeyInfo,
        )

        return hashlib.sha256(public_bytes).hexdigest()
