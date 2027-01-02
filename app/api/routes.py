
import json
from uuid import uuid4

from fastapi import (
    APIRouter,
    HTTPException,
    BackgroundTasks,
    Depends,
)

from app.models.request import UserAttributionRequest
from app.models.response import (
    AttributionJobResponse,
    UserAttributionResult,
    ProcessingStatus,
)
from app.database.jobs import (
    initialize_database,
    create_or_get_job,
    DuplicateEventConflict,
    QueueCapacityExceeded,
    get_job,
)
from app.workers.worker import run_job
from app.security.auth import (
    verify_api_key,
    verify_host_access,
)
from app.security.logging_config import logger


router = APIRouter(
    prefix="/v1",
    tags=["User Attribution"],
    dependencies=[Depends(verify_api_key)],
)

initialize_database()


@router.post(
    "/user-attributions",
    status_code=202,
    responses={
        401: {"description": "Invalid or missing API key"},
        403: {"description": "Host access denied"},
        409: {"description": "Conflicting duplicate request"},
        503: {
            "description": "Attribution queue is full",
            "headers": {
                "Retry-After": {
                    "description": "Retry delay in seconds",
                    "schema": {"type": "integer", "example": 5},
                }
            },
        },
    },
)
async def create_user_attribution(
    request: UserAttributionRequest,
    background_tasks: BackgroundTasks,
):
    verify_host_access(request.host_id)

    attribution_id = str(uuid4())
    request_data = request.model_dump(mode="json")

    try:
        attribution_id, status, created = create_or_get_job(
            attribution_id,
            request_data,
        )
    except QueueCapacityExceeded as exc:
        raise HTTPException(
            status_code=503,
            detail="Attribution queue is full.",
            headers={"Retry-After": "5"},
        ) from exc

    except DuplicateEventConflict as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    if not created:
        return {
            "attribution_id": attribution_id,
            "status": ProcessingStatus(status),
            "message": "Existing attribution job returned.",
        }

    logger.info(
        "Attribution job created",
        extra={
            "attribution_id": attribution_id,
            "event_id": request.event_id,
            "host_id": request.host_id,
        },
    )

    background_tasks.add_task(
        run_job,
        attribution_id,
        request_data,
    )

    return {
        "attribution_id": attribution_id,
        "status": ProcessingStatus.QUEUED,
        "message": "Attribution job accepted for processing.",
    }


@router.get(
    "/user-attributions/{attribution_id}",
    response_model=AttributionJobResponse,
)
async def read_user_attribution(attribution_id: str):

    job = get_job(attribution_id)

    if job is None:
        raise HTTPException(
            status_code=404,
            detail="Attribution job not found.",
        )

    job_host_id = job["request"]["host_id"]
    verify_host_access(job_host_id)

    result = None

    if job["result"] is not None:
        result = UserAttributionResult.model_validate_json(
            json.dumps(job["result"])
        )

    response = AttributionJobResponse(
        schema_version=job["request"]["schema_version"],
        attribution_id=job["attribution_id"],
        event_id=job["request"]["event_id"],
        status=ProcessingStatus(job["status"]),
        result=result,
    )

    logger.info(
        "Attribution job retrieved",
        extra={
            "attribution_id": attribution_id,
            "host_id": job_host_id,
            "status": job["status"],
        },
    )

    return response