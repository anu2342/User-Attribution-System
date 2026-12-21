
import json
from pathlib import Path

from app.adapters.windows import WindowsSecurityAdapter
from app.evidence.provider import EvidenceNotFoundError
from app.config import settings
from app.security.evidence_signing import SignedEvidenceManifest
from app.security.logging_config import logger


class WindowsEvidenceProvider:

    def __init__(
        self,
        host_id,
        boot_id=None,
        security_service=None,
        max_events=100,
        correlation_hours=168,
    ):
        self.host_id = host_id
        self.security_service = security_service
        self.max_events = max_events
        self.correlation_hours = correlation_hours

        self.adapter = WindowsSecurityAdapter(
            host_id=host_id,
            boot_id=boot_id,
            collector_id=settings.collector_id,
            collection_key_id=settings.collection_key_id,
        )

        self.output_path = Path(
            r"C:\Users\UASCollector\AppData\Local\UAS\collector_output.json"
        )

        self._records = None

    def _load_records(self):
        if self._records is not None:
            return self._records

        if not self.output_path.is_file():
            raise RuntimeError(
                f"Independent collector output not found: {self.output_path}"
            )

        try:
            with self.output_path.open("r", encoding="utf-8") as file:
                events = json.load(file)

        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.error("Unable to read collector output: %s", str(exc))
            raise RuntimeError(
                "Unable to read independent Windows collector output"
            ) from exc

        if not isinstance(events, list) or not events:
            raise RuntimeError(
                "Independent collector output must be a non-empty JSON list"
            )

        signed_manifests = {}

        for event in events:
            if not isinstance(event, dict):
                raise RuntimeError("Invalid collector event record")

            manifest = event.get("collector_manifest")
            signature = event.get("collector_signature")
            algorithm = event.get("collector_algorithm")

            if not isinstance(manifest, dict) or not signature:
                raise RuntimeError(
                    "Collector evidence is missing its signed manifest or signature"
                )

            if algorithm != "Ed25519":
                raise RuntimeError(
                    "Unsupported collector signature algorithm"
                )

            if event.get("collector_id") != settings.collector_id:
                raise RuntimeError(
                    "Collector identity does not match configured identity"
                )

            if event.get("collection_key_id") != settings.collection_key_id:
                raise RuntimeError(
                    "Collector key ID does not match configured key ID"
                )

            evidence_id = manifest.get("evidence_id")

            if not isinstance(evidence_id, str) or not evidence_id:
                raise RuntimeError(
                    "Collector manifest has no valid evidence ID"
                )

            if evidence_id in signed_manifests:
                raise RuntimeError(
                    f"Duplicate signed manifest: {evidence_id}"
                )

            signed_manifests[evidence_id] = SignedEvidenceManifest(
                manifest=manifest,
                signature=signature,
                algorithm=algorithm,
            )

        try:
            records = self.adapter.normalize(events)
        except Exception as exc:
            logger.exception(
                "Failed to normalize independent collector evidence"
            )
            raise RuntimeError(
                "Unable to normalize independent collector evidence"
            ) from exc

        record_ids = {record.evidence_id for record in records}

        if len(record_ids) != len(records):
            raise RuntimeError(
                "Normalized collector evidence contains duplicate IDs"
            )

        missing_manifests = record_ids - set(signed_manifests)

        if missing_manifests:
            raise RuntimeError(
                "Some normalized evidence records have no matching signed manifest"
            )

        if self.security_service is not None:
            self.security_service.signed_manifests.update(
                signed_manifests
            )

        self._records = records

        logger.info(
            "Loaded %s collector records and %s original signed manifests",
            len(records),
            len(signed_manifests),
        )

        return records

    async def resolve(self, host_id, evidence_id):
        if host_id != self.host_id:
            raise EvidenceNotFoundError(
                "Evidence host does not match provider host"
            )

        for record in self._load_records():
            if record.evidence_id == evidence_id:
                return record

        raise EvidenceNotFoundError(
            f"Evidence not found: {evidence_id}"
        )

    async def query(
        self,
        host_id,
        time_window,
        object_identity,
        path,
    ):
        if host_id != self.host_id:
            return []

        records = self._load_records()
        start, end = time_window

        return [
            record
            for record in records
            if (
                start <= record.timestamp <= end
                and (
                    path is None
                    or record.file_path == path
                )
            )
        ]
