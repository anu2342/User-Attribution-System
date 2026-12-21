
import os
from dataclasses import dataclass
from typing import Optional

from app.config import settings
from app.security.evidence_signing import (
    EvidenceSigningService,
    SignedEvidenceManifest,
)
from app.database.manifests import (
    initialize_collector_database,
    save_collector_registration,
    load_all_collector_registrations,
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

    def __init__(
        self,
        persist: bool = False,
        approved_fingerprint: Optional[str] = None,
    ):
        self.persist = persist
        self._collectors = {}

        self.approved_fingerprints = {}

        configured = os.getenv(
            "UAS_APPROVED_COLLECTOR_FINGERPRINTS",
            "",
        )

        for entry in configured.split(","):
            if "=" in entry:
                collector_id, fingerprint = entry.split("=", 1)
                self.approved_fingerprints[
                    collector_id.strip()
                ] = fingerprint.strip().lower()

        legacy = (
            settings.approved_collector_fingerprint
            if approved_fingerprint is None
            else approved_fingerprint
        )

        self.legacy_fingerprint = legacy.strip().lower()

        if self.persist:
            initialize_collector_database()

            for row in load_all_collector_registrations():
                registration = CollectorRegistration(
                    **{
                        **row,
                        "active": bool(row["active"]),
                    }
                )
                self._collectors[registration.collector_id] = registration

    def _approved_for(self, collector_id):
        return (
            self.approved_fingerprints.get(collector_id)
            or self.legacy_fingerprint
        )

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

        approved = self._approved_for(collector_id)

        if not approved:
            raise ValueError(
                f"No independently approved fingerprint configured for {collector_id}"
            )

        fingerprint = EvidenceSigningService.fingerprint(
            public_key_pem
        ).lower()

        if fingerprint != approved:
            raise ValueError(
                "Collector public key does not match its approved fingerprint"
            )

        registration = CollectorRegistration(
            collector_id=collector_id,
            host_id=host_id,
            public_key_pem=public_key_pem,
            fingerprint=fingerprint,
        )

        if self.persist:
            save_collector_registration(registration)

        self._collectors[collector_id] = registration
        return registration

    def revoke_collector(self, collector_id: str) -> bool:
        registration = self._collectors.get(collector_id)

        if registration is None:
            return False

        registration.active = False

        if self.persist:
            save_collector_registration(registration)

        return True

    def get_registration(self, collector_id: str):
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
                ).lower()
            )

            if current_fingerprint != registration.fingerprint.lower():
                reasons.append(
                    "Collector public key fingerprint mismatch"
                )

            approved = self._approved_for(collector_id)

            if not approved:
                reasons.append(
                    "No independently approved fingerprint is configured"
                )
            elif current_fingerprint != approved:
                reasons.append(
                    "Collector key does not match its independently approved fingerprint"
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
