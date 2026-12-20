
from datetime import timedelta

from app.evidence.provider import (
    EvidenceNotFoundError,
    ObjectIdentity,
)
from app.services.correlation import correlate_evidence
from app.services.attribution import determine_attribution
from app.services.evidence_validation import EvidenceValidator


DEFAULT_WINDOW_SECONDS = 300


async def investigate_event(
    request,
    evidence_provider,
    security_service=None,
):
    """
    Collect, scope-check, and validate evidence
    for one file event.
    """

    limitations = []
    records = []
    if security_service is not None:
        validator = EvidenceValidator(
            trusted_public_key_pem=security_service.public_key_pem,
            signed_manifests=security_service.signed_manifests,
            collector_registry=security_service.collector_registry,
        )
    else:
        validator = EvidenceValidator()

    detected_at = request.detected_at

    if request.change_window is not None:
        start_time = request.change_window.start_at
        end_time = request.change_window.end_at
    else:
        start_time = detected_at - timedelta(
            seconds=DEFAULT_WINDOW_SECONDS
        )
        end_time = detected_at + timedelta(
            seconds=DEFAULT_WINDOW_SECONDS
        )
        limitations.append(
            "Default five-minute investigation window used."
        )

    object_identity = None

    if request.file_identity is not None:
        object_identity = ObjectIdentity(
            volume_id=request.file_identity.volume_id,
            object_id=request.file_identity.object_id,
        )

    for reference in request.evidence_refs:
        try:
            record = await evidence_provider.resolve(
                request.host_id,
                reference.evidence_id,
            )

            if record.host_id != request.host_id:
                limitations.append(
                    f"Evidence {reference.evidence_id} belongs to another host."
                )
                continue

            records.append(record)

        except EvidenceNotFoundError:
            limitations.append(
                f"Evidence {reference.evidence_id} was not found."
            )

    paths_to_search = [request.file_path]

    if request.previous_path:
        paths_to_search.append(request.previous_path)

    for path in paths_to_search:
        queried_records = await evidence_provider.query(
            host_id=request.host_id,
            time_window=(start_time, end_time),
            object_identity=object_identity,
            path=path,
        )

        for record in queried_records:
            if record.host_id == request.host_id:
                records.append(record)

    records = correlate_evidence(records)

    matching_records = []

    for record in records:
        if record.timestamp < start_time or record.timestamp > end_time:
            continue

        if record.host_id != request.host_id:
            continue

        is_auth_evidence = (
            getattr(record, "event_type", None) is None
            and getattr(record, "session_id", None) is not None
        )

        if not is_auth_evidence:

            if (
                request.event_type.value == "MODIFIED"
                and record.event_type == "WRITE_ACCESS"
            ):
                limitations.append(
                    f"Evidence {record.evidence_id} indicates write access, "
                    "but does not independently confirm file modification."
                )

                validation = validator.validate(record)

                if not validation.valid:
                    limitations.append(
                        f"Evidence {record.evidence_id} failed validation: "
                        + "; ".join(validation.reasons)
                )

                matching_records.append(record)
                continue
            

            if record.event_type != request.event_type.value:
                continue

            if not record.operation_successful:
                continue

            if object_identity is not None:
                if record.object_identity != object_identity:
                    continue
            else:
                if record.file_path not in set(paths_to_search):
                    continue

        validation = validator.validate(record)

        if not validation.valid:
            limitations.append(
                f"Evidence {record.evidence_id} failed validation: "
                + "; ".join(validation.reasons)
            )

        matching_records.append(record)

    for record in matching_records:
        limitations.extend(record.coverage_gaps)

    result = determine_attribution(
        matching_records,
        request.event_type.value,
    )

    if not matching_records and limitations:
        result["limitations"] = sorted(
            set(result.get("limitations", []) + limitations)
        )
    

    result["event_id"] = request.event_id
    result["host_id"] = request.host_id
    result["event_type"] = request.event_type.value
    result["evidence_count"] = len(matching_records)
    result["limitations"] = sorted(
        set(result.get("limitations", []) + limitations)
    )
    return result
