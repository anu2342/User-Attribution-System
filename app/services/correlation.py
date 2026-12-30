
from app.evidence.provider import NormalizedEvidenceRecord


def correlate_evidence(
    records: list[NormalizedEvidenceRecord]
) -> list[NormalizedEvidenceRecord]:

    unique_records = {}

    for record in records:
        key = (
            record.host_id,
            record.boot_id,
            record.native_record_id,
            record.evidence_id,
            record.event_type,
        )

        unique_records[key] = record

    return list(unique_records.values())


def has_operation_evidence(
    records: list[NormalizedEvidenceRecord],
    expected_event_type: str
) -> bool:

    for record in records:
        if (
            record.event_type == expected_event_type
            and record.operation_successful
        ):
            return True

    return False


def filter_matching_evidence(
    records: list[NormalizedEvidenceRecord],
    host_id: str,
    start_at,
    end_at,
    file_path: str,
    event_type: str,
) -> list[NormalizedEvidenceRecord]:

    matching_records = []

    for record in records:

        if record.host_id != host_id:
            continue

        if not start_at <= record.timestamp <= end_at:
            continue

        if record.file_path != file_path:
            continue

        if record.event_type != event_type:
            continue

        if not record.operation_successful:
            continue

        matching_records.append(record)

    return matching_records


def identify_actor_candidates(
    records: list[NormalizedEvidenceRecord]
) -> dict:

    candidates = {}

    for record in records:

        principal_id = record.principal_id

        if not principal_id:
            continue

        if principal_id not in candidates:
            candidates[principal_id] = []

        candidates[principal_id].append(record.evidence_id)

    return candidates
