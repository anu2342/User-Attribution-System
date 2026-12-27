
from datetime import datetime, timezone

from app.models.response import (
    UserAttributionResult,
    ProcessingStatus,
    AttributionStatus,
    AccountType,
)


def convert_identity(identity):
    if identity is None:
        return None

    data = dict(identity)
    raw_type = data.get("account_type", "UNKNOWN")
    data["account_type"] = AccountType(raw_type)

    return data


def convert_candidate(candidate):
    data = dict(candidate)

    data["actor"] = convert_identity(data["actor"])
    data["login_account"] = convert_identity(
        data.get("login_account")
    )

    return data


def map_investigation_result(
    request,
    attribution_id: str,
    investigation_result: dict,
) -> UserAttributionResult:

    limitations = sorted(
        set(investigation_result.get("limitations", []))
    )

    raw_status = investigation_result.get(
        "attribution_status",
        "UNKNOWN",
    )

    attribution_status = AttributionStatus(raw_status)

    if attribution_status in (
        AttributionStatus.UNKNOWN,
        AttributionStatus.AMBIGUOUS,
    ):
        if not limitations:
            limitations.append(
                "Attribution could not be established conclusively."
            )

    processing_status = (
        ProcessingStatus.PARTIAL
        if limitations
        else ProcessingStatus.COMPLETED
    )

    result_data = {
        "schema_version": "1.0",
        "attribution_id": attribution_id,
        "event_id": request.event_id,
        "host_id": request.host_id,
        "file_path": request.file_path,
        "completed_at": datetime.now(timezone.utc),
        "status": processing_status,
        "attribution_status": attribution_status,
        "actor": convert_identity(
            investigation_result.get("actor")
        ),
        "login_account": convert_identity(
            investigation_result.get("login_account")
        ),
        "session": investigation_result.get("session"),
        "candidates": [
            convert_candidate(candidate)
            for candidate in investigation_result.get(
                "candidates", []
            )
        ],
        "process_evidence": investigation_result.get(
            "process_evidence", []
        ),
        "evidence_ids": investigation_result.get(
            "evidence_ids", []
        ),
        "limitations": limitations,
        "independent_source_trusted": investigation_result.get(
            "independent_source_trusted", False
        ),
    }

    return UserAttributionResult.model_validate(result_data)

from datetime import datetime, timezone

from app.models.response import (
    UserAttributionResult,
    ProcessingStatus,
    AttributionStatus,
    AccountType,
)


def convert_identity(identity):
    if identity is None:
        return None

    data = dict(identity)
    raw_type = data.get("account_type", "UNKNOWN")
    data["account_type"] = AccountType(raw_type)

    return data


def convert_candidate(candidate):
    data = dict(candidate)

    data["actor"] = convert_identity(data["actor"])
    data["login_account"] = convert_identity(
        data.get("login_account")
    )

    return data


def map_investigation_result(
    request,
    attribution_id: str,
    investigation_result: dict,
) -> UserAttributionResult:

    limitations = sorted(
        set(investigation_result.get("limitations", []))
    )

    raw_status = investigation_result.get(
        "attribution_status",
        "UNKNOWN",
    )

    attribution_status = AttributionStatus(raw_status)

    if attribution_status in (
        AttributionStatus.UNKNOWN,
        AttributionStatus.AMBIGUOUS,
    ):
        if not limitations:
            limitations.append(
                "Attribution could not be established conclusively."
            )

    processing_status = (
        ProcessingStatus.PARTIAL
        if limitations
        else ProcessingStatus.COMPLETED
    )

    result_data = {
        "schema_version": "1.0",
        "attribution_id": attribution_id,
        "event_id": request.event_id,
        "host_id": request.host_id,
        "file_path": request.file_path,
        "completed_at": datetime.now(timezone.utc),
        "status": processing_status,
        "attribution_status": attribution_status,
        "actor": convert_identity(
            investigation_result.get("actor")
        ),
        "login_account": convert_identity(
            investigation_result.get("login_account")
        ),
        "session": investigation_result.get("session"),
        "candidates": [
            convert_candidate(candidate)
            for candidate in investigation_result.get(
                "candidates", []
            )
        ],
        "process_evidence": investigation_result.get(
            "process_evidence", []
        ),
        "evidence_ids": investigation_result.get(
            "evidence_ids", []
        ),
        "limitations": limitations,
        "independent_source_trusted": investigation_result.get(
            "independent_source_trusted", False
        ),
   }

    return UserAttributionResult.model_validate(result_data)
