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
            collector_id=settings.collector_id,
            collection_key_id=settings.collection_key_id,
        )

        self.max_events = max_events
        self._records = None

    def _load_records(self):
        if self._records is None:
            raw_events = self.collector.collect(
                max_events=self.max_events
            )
            records = self.adapter.normalize(raw_events)

            # Collection by the UAS service alone does not establish
            # independent collector trust or evidence authenticity.
            for record in records:
                record.integrity_verified = False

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
