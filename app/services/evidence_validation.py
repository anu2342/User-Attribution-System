
import hashlib
import hmac

from dataclasses import dataclass
from typing import Optional

from app.evidence.provider import NormalizedEvidenceRecord
from app.security.evidence_signing import SignedEvidenceManifest
from app.security.collector_trust import CollectorTrustRegistry


@dataclass
class EvidenceValidationResult:
    valid: bool
    evidence_id: str
    reasons: list[str]
    digest_verified: bool = False
    manifest_verified: bool = False
    collector_registered: bool = False
    signature_verified: bool = False
    independent_source_trusted: bool = False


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

        # Preserve the original dictionary reference.
        # The provider may populate it after validator creation.
        self.signed_manifests = (
            signed_manifests
            if signed_manifests is not None
            else {}
        )

        self.collector_registry = collector_registry

    def validate(self, record: NormalizedEvidenceRecord):

        reasons = []

        digest_verified = False
        manifest_verified = False
        collector_registered = False
        signature_verified = False

        # 1. Basic evidence checks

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

        # 2. Verify original evidence digest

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

            digest_verified = hmac.compare_digest(
                record.digest,
                calculated_digest,
            )

            if not digest_verified:
                if record.raw_event_xml is not None:
                    reasons.append(
                        "Evidence integrity digest does not match original XML"
                    )
                else:
                    reasons.append(
                        "Evidence integrity digest does not match original data"
                    )

        # 3. Verify signed evidence manifest

        signed = self.signed_manifests.get(record.evidence_id)

        if signed is None:
            reasons.append("Signed evidence manifest is missing")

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
                mismatches = []

                for field, expected in expected_values.items():
                    if manifest.get(field) != expected:
                        mismatches.append(field)

                if mismatches:
                    for field in mismatches:
                        reasons.append(
                            f"Signed manifest does not match evidence field: {field}"
                        )

                    if "collector_id" in mismatches:
                        reasons.append(
                            "Signed manifest collector identity mismatch"
                        )

                else:
                    manifest_verified = True

            # 4. Verify collector registration and signature

            if self.collector_registry is None:
                reasons.append(
                    "Independent collector registry verification is not configured"
                )

            elif record.collector_id and record.host_id:
                registration = (
                    self.collector_registry.get_registration(
                        record.collector_id
                    )
                )

                collector_registered = (
                    registration is not None
                    and registration.active
                    and registration.host_id == record.host_id
                )

                trust_result = (
                    self.collector_registry.verify_collector(
                        collector_id=record.collector_id,
                        host_id=record.host_id,
                        signed_manifest=signed,
                    )
                )

                if not trust_result.trusted:
                    reasons.extend(trust_result.reasons)
                else:
                    signature_verified = True

            else:
                reasons.append(
                    "Evidence collector identity or host identity is missing"
                )

        # 5. Establish independent source trust

        independent_source_trusted = (
            record.source != "LINUX_AUDIT"
            and digest_verified
            and manifest_verified
            and collector_registered
            and signature_verified
        )

        if record.source == "LINUX_AUDIT":
            reasons.append(
                "Original Linux audit event authenticity has not been "
                "independently validated"
            )

        # 6. Final validation

        valid = (
            not reasons
            and digest_verified
            and manifest_verified
            and collector_registered
            and signature_verified
            and independent_source_trusted
        )

        return EvidenceValidationResult(
            valid=valid,
            evidence_id=record.evidence_id,
            reasons=list(dict.fromkeys(reasons)),
            digest_verified=digest_verified,
            manifest_verified=manifest_verified,
            collector_registered=collector_registered,
            signature_verified=signature_verified,
            independent_source_trusted=independent_source_trusted,
        )
