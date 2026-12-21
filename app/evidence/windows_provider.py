
from app.adapters.windows import WindowsSecurityAdapter
from app.adapters.windows_collector import (
    WindowsSecurityEventCollector,
)
from app.evidence.provider import EvidenceNotFoundError
from app.config import settings
from app.database.manifests import save_manifest
from app.security.logging_config import logger


class WindowsEvidenceProvider:

    def __init__(
        self,
        host_id: str,
        boot_id=None,
        max_events: int = 100,
        correlation_hours: int = 168,
        security_service=None,
    ):
        self.host_id = host_id
        self.security_service = security_service

        self.collector = WindowsSecurityEventCollector()

        self.adapter = WindowsSecurityAdapter(
            host_id=host_id,
            boot_id=boot_id,
            collector_id=settings.collector_id,
            collection_key_id=settings.collection_key_id,
        )

        self.max_events = max_events
        self.correlation_hours = correlation_hours

        self._records = None

    def _load_records(self):
        if self._records is None:
            raw_events = self.collector.collect(
                max_events=self.max_events,
                correlation_hours=self.correlation_hours,
            )

            records = self.adapter.normalize(raw_events)

            if self.security_service is not None:
                for record in records:
                    if record.digest:
                        signed = self.security_service.sign_evidence(record)
                        save_manifest(signed)

                        self.security_service.signed_manifests[
                            record.evidence_id
                        ] = signed

            self._records = records

        return self._records
    
    async def resolve(self, host_id, evidence_id):

        if host_id != self.host_id:
            logger.warning(
                "Evidence resolve host mismatch",
                extra={
                    "requested_host_id": host_id,
                    "provider_host_id": self.host_id,
                    "requested_evidence_id": evidence_id,
                },
            )
            raise EvidenceNotFoundError(evidence_id)

        records = self._load_records()

        matching_record = next(
            (
                record
                for record in records
                if record.evidence_id == evidence_id
            ),
            None,
        )

        print("\n========== EVIDENCE RESOLVE DIAGNOSTIC ==========")
        print("Requested evidence ID:", evidence_id)
        print("Requested host ID:", host_id)
        print("Provider host ID:", self.host_id)
        print("Total records collected:", len(records))
        print("Target found:", matching_record is not None)
        print(
            "First 20 evidence IDs:",
            [record.evidence_id for record in records[:20]],
        )
        print("=================================================\n")

        if matching_record is not None:
            return matching_record

        raise EvidenceNotFoundError(evidence_id)
    
    async def query(
        self,
        host_id,
        time_window,
        object_identity,
        path,
    ):
        if host_id != self.host_id:
            return []

        start_time, end_time = time_window
        results = []

        for record in self._load_records():
            if not start_time <= record.timestamp <= end_time:
                continue

            if object_identity is not None:
                if record.object_identity != object_identity:
                    continue
            elif path is not None:
                if record.file_path != path:
                    continue

            results.append(record)

        return results

