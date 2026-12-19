import hashlib
import hmac

from dataclasses import dataclass
from typing import Optional

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_signing import (
    EvidenceSigningService,
    SignedEvidenceManifest,
)


@dataclass
class EvidenceValidationResult:
    valid: bool
    evidence_id: str
    reasons: list[str]


class EvidenceValidator:

    def __init__(
        self,
        trusted_public_key_pem: Optional[str] = None,
        signed_manifests: Optional[
            dict[str, SignedEvidenceManifest]
        ] = None,
    ):
        self.trusted_public_key_pem = trusted_public_key_pem
        self.signed_manifests = signed_manifests or {}

    def validate(
        self,
        record: NormalizedEvidenceRecord,
    ) -> EvidenceValidationResult:

        reasons = []

        if record.source == "SYNTHETIC_TEST_FIXTURE":
            reasons.append("Synthetic evidence is not trusted")

        if not record.provenance or not record.provenance.strip():
            reasons.append("Evidence provenance is missing")

        if not record.native_record_id:
            reasons.append("Native operating system record ID is missing")

        if not record.host_id:
            reasons.append("Host identity is missing")

        if not record.digest:
            reasons.append("Evidence integrity digest is missing")

        if record.digest and record.raw_event_xml:
            calculated_digest = hashlib.sha256(
                record.raw_event_xml.encode("utf-8")
            ).hexdigest()

            if not hmac.compare_digest(
                record.digest,
                calculated_digest,
            ):
                reasons.append(
                    "Evidence integrity digest does not match original XML"
                )

        elif record.digest and not record.raw_event_xml:
            reasons.append(
                "Original event XML is missing; digest cannot be verified"
            )

        signed = self.signed_manifests.get(record.evidence_id)

        if signed is None:
            reasons.append(
                "Signed evidence manifest is missing"
            )
            reasons.append(
                "Digest consistency checked, but independent collection trust validation is not implemented"
            )

        elif not self.trusted_public_key_pem:
            reasons.append(
                "Trusted evidence verification public key is not configured"
            )

        else:
            manifest = signed.manifest

            expected_values = {
                "evidence_id": record.evidence_id,
                "source": record.source,
                "native_record_id": record.native_record_id,
                "host_id": record.host_id,
                "timestamp": record.timestamp.isoformat(),
                "digest": record.digest,
                "provenance": record.provenance,
            }

            for field, expected in expected_values.items():
                if manifest.get(field) != expected:
                    reasons.append(
                        f"Signed manifest does not match evidence field: {field}"
                    )

            if not EvidenceSigningService.verify_manifest(
                signed,
                self.trusted_public_key_pem,
            ):
                reasons.append(
                    "Evidence manifest signature verification failed"
                )

        # A valid signature alone cannot authenticate the original
        # Windows event or prove that the collection source is trusted.
        if not reasons:
            reasons.append(
                "Signature verified, but independent collection source trust is not implemented"
            )

        return EvidenceValidationResult(
            valid=False,
            evidence_id=record.evidence_id,
            reasons=reasons,
        )