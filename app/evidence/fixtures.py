
from datetime import datetime

from app.evidence.provider import (
    EvidenceNotFoundError,
    NormalizedEvidenceRecord,
    ObjectIdentity,
)


class FixtureEvidenceProvider:

    def __init__(self, records=None):
        self.records = records or []

    async def resolve(
        self,
        host_id: str,
        evidence_id: str,
    ) -> NormalizedEvidenceRecord:

        for record in self.records:
            if (
                record.host_id == host_id
                and record.evidence_id == evidence_id
            ):
                return record

        raise EvidenceNotFoundError(
            f"Evidence {evidence_id} not found for host {host_id}"
        )

    async def query(
        self,
        host_id: str,
        time_window: tuple[datetime, datetime],
        object_identity: ObjectIdentity | None = None,
        path: str | None = None,
    ) -> list[NormalizedEvidenceRecord]:

        start_at, end_at = time_window

        if start_at > end_at:
            raise ValueError("Invalid time window")

        matching_records = []

        for record in self.records:
            if record.host_id != host_id:
                continue

            if not (start_at <= record.timestamp <= end_at):
                continue

            if object_identity is not None:
                if record.object_identity != object_identity:
                    continue

            elif path is not None:
                if record.file_path != path:
                    continue

            matching_records.append(record)

        return sorted(
            matching_records,
            key=lambda record: record.timestamp,
        )

def create_sample_evidence(request=None):
    from datetime import datetime, timezone

    if request is None:
        detected_at = datetime.now(timezone.utc)

        record = NormalizedEvidenceRecord(
            evidence_id="AUDIT-001",
            source="SYNTHETIC_TEST_FIXTURE",
            native_record_id="TEST-RECORD-001",
            timestamp=detected_at,
            host_id="HOST-001",
            boot_id="TEST-BOOT-001",
            digest=None,
            provenance="Synthetic test evidence",
            file_path="/var/log/example.txt",
            event_type="MODIFIED",
            operation_successful=True,
            principal_id="S-1-5-21-TEST-1001",
            username="testuser",
            domain="TESTDOMAIN",
            account_type="SYSTEM",
            correlation_id="TEST-CORRELATION-001",
            coverage_gaps=[],
            )
    

        return [record]

    detected_at = request.detected_at
    host_id = request.host_id
    file_path = request.file_path
    event_type = request.event_type.value

    object_identity = None

    if request.file_identity is not None:
        object_identity = ObjectIdentity(
            volume_id=request.file_identity.volume_id,
            object_id=request.file_identity.object_id,
        )

    audit_record = NormalizedEvidenceRecord(
        evidence_id="EVD-003",
        source="OS_AUDIT",
        native_record_id="AUDIT-1001",
        timestamp=detected_at,
        host_id=host_id,
        boot_id="TEST-BOOT-001",
        digest=None,
        provenance="Synthetic OS audit fixture",
        file_path=file_path,
        object_identity=object_identity,
        event_type=event_type,
        operation_successful=True,
        principal_id="0",
        username="root",
        domain=None,
        account_type="SYSTEM",
        coverage_gaps=[],
    )

    auth_record = NormalizedEvidenceRecord(
        evidence_id="EVD-005",
        source="AUTH_LOG",
        native_record_id="AUTH-1001",
        timestamp=detected_at,
        host_id=host_id,
        boot_id="TEST-BOOT-001",
        digest=None,
        provenance="Synthetic SSH authentication fixture",
        file_path=None,
        object_identity=None,
        event_type=None,
        operation_successful=True,
        principal_id="1000",
        username="admin1",
        domain=None,
        account_type="HUMAN_ACCOUNT",
        login_principal_id="1000",
        login_username="admin1",
        session_id="42",
        session_type="SSH",
        correlation_id="TEST-CORRELATION-001",
        coverage_gaps=[],
    )

    return [audit_record, auth_record]
