
import json
import os
import sys
import hashlib
import getpass
from datetime import datetime, timezone

from app.config import settings
from app.security.evidence_signing import (
    EvidenceSigningService,
)


def collect_and_sign():
    if os.name != "nt":
        raise RuntimeError("Windows collector requires Windows")

    expected_account = "uascollector"
    actual_account = getpass.getuser().lower()

    if actual_account != expected_account:
        raise PermissionError(
            "Collector must run under the UASCollector account. "
            f"Current account: {actual_account}"
        )

    private_path = settings.collector_private_key_path

    if not private_path.is_file():
        raise FileNotFoundError(
            f"Collector private key not found: {private_path}"
        )

    private_key = private_path.read_text(encoding="utf-8")

    # Import here to avoid circular imports.
    from app.adapters.windows_collector import (
        WindowsSecurityEventCollector,
    )

    host_id = os.getenv("UAS_HOST_ID", "").strip()

    if not host_id:
        raise RuntimeError("UAS_HOST_ID must be configured")

    collector = WindowsSecurityEventCollector()
    events = collector.collect()

    signed_events = []

    for event in events:
        raw_xml = event.get("raw_xml")

        if not raw_xml:
            continue

        digest = hashlib.sha256(
            raw_xml.encode("utf-8")
        ).hexdigest()

        evidence_id = f"WIN-{event['record_id']}"

        manifest = EvidenceSigningService.create_manifest(
            evidence_id=evidence_id,
            source="WINDOWS_SECURITY",
            native_record_id=str(event["record_id"]),
            host_id=host_id,
            timestamp=datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            ).astimezone(timezone.utc).isoformat(),
            digest=digest,
            provenance="Windows Security Event Log collected by UASCollector",
            collector_id=settings.collector_id,
        )

        boot_started_at = event.get("boot_started_at")

        if boot_started_at:
            boot_time = datetime.fromisoformat(
                boot_started_at.replace("Z", "+00:00")
            )
            event_time = datetime.fromisoformat(
                manifest["timestamp"]
            )

            if (
                boot_time.tzinfo is None
                or boot_time.utcoffset().total_seconds() != 0
                or boot_time > event_time
            ):
                raise ValueError("Invalid Windows boot timestamp")

            manifest["boot_started_at"] = boot_time.isoformat()
            manifest["boot_identity_source"] = (
                "Win32_OperatingSystem.LastBootUpTime"
            )

        signed = EvidenceSigningService.sign_manifest(
            manifest,
            private_key,
        )

        event["collector_manifest"] = signed.manifest
        event["collector_signature"] = signed.signature
        event["collector_algorithm"] = signed.algorithm
        event["collector_id"] = settings.collector_id
        event["collection_key_id"] = settings.collection_key_id

        signed_events.append(event)

    return signed_events


if __name__ == "__main__":
    try:
        result = collect_and_sign()
        print(json.dumps(result, separators=(",", ":")))
    except Exception as exc:
        print(
            json.dumps({"error": str(exc)}),
            file=sys.stderr,
        )
        sys.exit(1)
