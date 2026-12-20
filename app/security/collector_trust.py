
from dataclasses import dataclass
from typing import Optional

from app.security.evidence_signing import (
    EvidenceSigningService,
    SignedEvidenceManifest,
)


@dataclass
class CollectorRegistration:
    collector_id: str
    host_id: str
    public_key_pem: str
    fingerprint: str
    active: bool = True


@dataclass
class CollectorTrustResult:
    trusted: bool
    collector_id: str
    host_id: str
    reasons: list[str]


class CollectorTrustRegistry:
    """
    In-memory prototype registry for trusted evidence collectors.

    Production registration requires a separately authenticated
    administrative enrollment process.
    """

    def __init__(self):
        self._collectors: dict[str, CollectorRegistration] = {}

    def register_collector(
        self,
        collector_id: str,
        host_id: str,
        public_key_pem: str,
    ) -> CollectorRegistration:

        if not collector_id or not collector_id.strip():
            raise ValueError("Collector ID is required")

        if not host_id or not host_id.strip():
            raise ValueError("Host ID is required")

        if not public_key_pem or not public_key_pem.strip():
            raise ValueError("Collector public key is required")

        if collector_id in self._collectors:
            raise ValueError("Collector is already registered")

        fingerprint = EvidenceSigningService.fingerprint(
            public_key_pem
        )

        registration = CollectorRegistration(
            collector_id=collector_id,
            host_id=host_id,
            public_key_pem=public_key_pem,
            fingerprint=fingerprint,
        )

        self._collectors[collector_id] = registration
        return registration

    def revoke_collector(self, collector_id: str) -> bool:

        registration = self._collectors.get(collector_id)

        if registration is None:
            return False

        registration.active = False
        return True

    def get_registration(
        self,
        collector_id: str,
    ) -> Optional[CollectorRegistration]:

        return self._collectors.get(collector_id)

    def verify_collector(
        self,
        collector_id: str,
        host_id: str,
        signed_manifest: SignedEvidenceManifest,
    ) -> CollectorTrustResult:

        reasons = []
        registration = self._collectors.get(collector_id)

        if registration is None:
            reasons.append("Collector is not registered")

        else:
            if not registration.active:
                reasons.append("Collector registration is revoked")

            if registration.host_id != host_id:
                reasons.append("Collector host identity mismatch")

            current_fingerprint = (
                EvidenceSigningService.fingerprint(
                    registration.public_key_pem
                )
            )

            if current_fingerprint != registration.fingerprint:
                reasons.append(
                    "Collector public key fingerprint mismatch"
                )

            manifest = getattr(signed_manifest, "manifest", None)

            if not isinstance(manifest, dict):
                reasons.append("Signed evidence manifest is invalid")

            else:
                if manifest.get("collector_id") != collector_id:
                    reasons.append(
                        "Signed manifest collector identity mismatch"
                    )

                if manifest.get("host_id") != host_id:
                    reasons.append(
                        "Signed manifest host identity mismatch"
                    )

            if not EvidenceSigningService.verify_manifest(
                signed_manifest,
                registration.public_key_pem,
            ):
                reasons.append(
                    "Collector evidence signature verification failed"
                )

        return CollectorTrustResult(
            trusted=not reasons,
            collector_id=collector_id,
            host_id=host_id,
            reasons=reasons,
        )
