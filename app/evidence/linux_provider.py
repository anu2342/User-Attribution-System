from app.adapters.linux import LinuxAuditAdapter
from app.adapters.linux_collector import LinuxAuditCollector
from app.evidence.provider import EvidenceNotFoundError
from app.config import settings


class LinuxEvidenceProvider:

    def __init__(
        self,
        host_id: str,
        boot_id=None,
        max_events: int = 100,
        security_service=None,
    ):
        self.host_id = host_id
        self.security_service = security_service
        self.collector = LinuxAuditCollector()

        self.adapter = LinuxAuditAdapter(
            host_id=host_id,
            boot_id=boot_id,
            collector_id=settings.linux_collector_id,
            collection_key_id=settings.linux_collection_key_id,
        )

        self.max_events = max_events
        self._records = None

    def _load_records(self):
        if self._records is None:
            raw_events = self.collector.collect(
                max_events=self.max_events
            )

            records = self.adapter.normalize(raw_events)

            for record in records:
                if not hasattr(record, "coverage_gaps"):
                    record.coverage_gaps = []

                record.coverage_gaps.extend(
                    getattr(self.collector, "integrity_findings", [])
                )

            for record in records:
                # A signature does not independently establish
                # original OS event authenticity.
                record.integrity_verified = False

                if self.security_service is not None:
                    signed = self.security_service.sign_collector_manifest(
                        record
                    )

                    record.collector_manifest = signed.manifest
                    record.collector_signature = signed.signature
                    record.collector_algorithm = signed.algorithm

            self._records = records

        return self._records

    async def resolve(self, host_id, evidence_id):
        if host_id != self.host_id:
            raise EvidenceNotFoundError(evidence_id)

        for record in self._load_records():
            if record.evidence_id == evidence_id:
                return record

        raise EvidenceNotFoundError(evidence_id)

    async def query(
        self,
        host_id,
        time_window,
        object_identity=None,
        path=None,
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
