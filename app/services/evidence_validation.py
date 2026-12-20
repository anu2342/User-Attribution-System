
import hashlib
import hmac

from dataclasses import dataclass
from typing import Optional

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_signing import (
    EvidenceSigningService,
    SignedEvidenceManifest,
)
from app.security.collector_trust import CollectorTrustRegistry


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
        collector_registry: Optional[
            CollectorTrustRegistry
        ] = None,
    ):
        self.trusted_public_key_pem = trusted_public_key_pem
        self.signed_manifests = signed_manifests or {}
        self.collector_registry = collector_registry

    def validate(self, record: NormalizedEvidenceRecord):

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

        raw_data = (
            record.raw_event_xml
            if record.raw_event_xml is not None
            else record.raw_event_data
        )

        if raw_data is None:
            if record.raw_event_xml is None:
                reasons.append(
                    "Original event XML is missing; digest cannot be verified"
                )
            else:
                reasons.append(
                    "Original event data is missing; digest cannot be verified"
                )

        elif record.digest:
            calculated_digest = hashlib.sha256(
                raw_data.encode("utf-8")
            ).hexdigest()

            if not hmac.compare_digest(record.digest, calculated_digest):
                if record.raw_event_xml is not None:
                    reasons.append(
                        "Evidence integrity digest does not match original XML"
                    )
                else:
                    reasons.append(
                        "Evidence integrity digest does not match original data"
                    )

        signed = self.signed_manifests.get(record.evidence_id)

        if signed is None:
            reasons.append("Signed evidence manifest is missing")
            reasons.append(
                "Digest consistency checked, but independent collection "
                "trust validation is not implemented"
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
                "collector_id": record.collector_id,
            }

            if not isinstance(manifest, dict):
                reasons.append("Signed evidence manifest is invalid")
            else:
                for field, expected in expected_values.items():
                    if manifest.get(field) != expected:
                        reasons.append(
                            f"Signed manifest does not match evidence field: {field}"
                        )

            if self.collector_registry is None:
                reasons.append(
                    "Independent collector registry verification is not configured"
                )

            elif record.collector_id and record.host_id:
                trust_result = self.collector_registry.verify_collector(
                        collector_id=record.collector_id,
                        host_id=record.host_id,
                        signed_manifest=signed,
                )

                reasons.extend(trust_result.reasons)

                if trust_result.trusted:
                        reasons.append(
                            "Signature verified, but independent collection "
                            "source trust is not fully established"
                        )
            else:
                reasons.append(
                    "Evidence collector identity or host identity is missing"
                )

        # The optional trusted service key is not a substitute
        # for independent collector verification.
        if (
            self.collector_registry is None
            and self.trusted_public_key_pem
        ):
            reasons.append(
                "Independent collector registry verification is not configured"
            )

        return EvidenceValidationResult(
            valid=not reasons,
            evidence_id=record.evidence_id,
            reasons=list(dict.fromkeys(reasons)),
        )
