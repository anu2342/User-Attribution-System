
import sys
import asyncio
from app.workers.process_timeout import execute_with_timeout

JOB_TIMEOUT_SECONDS = 300
MAX_CONCURRENT_INVESTIGATIONS = 2

_investigation_slots = asyncio.Semaphore(
    MAX_CONCURRENT_INVESTIGATIONS
)

from app.models.request import (
    UserAttributionRequest,
    OperatingSystem,
)

from app.database.jobs import (
    update_job,
    get_jobs_by_status,
    recover_interrupted_jobs,
)

from app.evidence.fixtures import (
    FixtureEvidenceProvider,
    create_sample_evidence,
)

from app.evidence.windows_provider import (
    WindowsEvidenceProvider,
)

from app.evidence.linux_provider import (
    LinuxEvidenceProvider,
)

from app.services.investigation import investigate_event
from app.services.result_mapper import map_investigation_result
from app.security.logging_config import logger
from app.security.evidence_security import (
    EvidenceSecurityService,
    LinuxEvidenceSecurityService,
)


def create_evidence_provider(request, security_service=None):

    if request.os == OperatingSystem.WINDOWS:
        logger.info(
            "Using Windows Security evidence provider",
            extra={"host_id": request.host_id},
        )

        return WindowsEvidenceProvider(
            host_id=request.host_id,
            max_events=100,
            correlation_hours=168,
            security_service=security_service,
        )

    if request.os == OperatingSystem.LINUX:

        if sys.platform.startswith("linux"):
            logger.info(
                "Using Linux Audit evidence provider",
                extra={"host_id": request.host_id},
            )

            return LinuxEvidenceProvider(
                host_id=request.host_id,
                max_events=100,
                security_service=security_service,
            )

        logger.warning(
            "Using synthetic fixtures for Linux testing on non-Linux host",
            extra={"host_id": request.host_id},
        )

        return FixtureEvidenceProvider(
            create_sample_evidence(request)
        )

    raise ValueError(
        f"Unsupported operating system: {request.os}"
    )


async def investigate_in_process(request):
    if request.os == OperatingSystem.LINUX:
        security_service = LinuxEvidenceSecurityService()
    else:
        security_service = EvidenceSecurityService()

    evidence_provider = create_evidence_provider(
        request, security_service
    )

    return await investigate_event(
        request, evidence_provider, security_service
    )


def isolated_investigation(request_data):
    request = UserAttributionRequest.model_validate(
        request_data, strict=False
    )
    return asyncio.run(investigate_in_process(request))


async def run_investigation(request):
    async with _investigation_slots:
        return await execute_with_timeout(
            isolated_investigation,
            args=(request.model_dump(mode="json"),),
            timeout=JOB_TIMEOUT_SECONDS,
        )


async def process_attribution_job(attribution_id, request_data):

    logger.info(
        "Attribution job started",
        extra={"attribution_id": attribution_id},
    )

    try:
        update_job(attribution_id, "RUNNING")

        request = UserAttributionRequest.model_validate(
            request_data,
            strict=False,
        )

        investigation_result = await run_investigation(request)

        result = map_investigation_result(
            request=request,
            attribution_id=attribution_id,
            investigation_result=investigation_result,
        )

        result_data = result.model_dump(mode="json")

        update_job(
            attribution_id,
            result.status.value,
            result=result_data,
        )

        logger.info(
            "Attribution job completed",
            extra={
                "attribution_id": attribution_id,
                "status": result.status.value,
                "attribution_status": result.attribution_status.value,
            },
        )

    except asyncio.TimeoutError:
        update_job(
            attribution_id,
            "FAILED",
            error_message="Attribution investigation timed out.",
        )
        logger.warning(
            "Attribution investigation timed out",
            extra={"attribution_id": attribution_id},
        )

    except Exception:
        update_job(
            attribution_id,
            "FAILED",
            error_message="Background attribution processing failed.",
        )

        logger.exception(
            "Attribution job failed",
            extra={"attribution_id": attribution_id},
        )


async def run_job(attribution_id, request_data):
    await process_attribution_job(attribution_id, request_data)


async def recover_pending_jobs():

    recovered_count = recover_interrupted_jobs()

    logger.info(
        "Interrupted jobs recovered",
        extra={"recovered_count": recovered_count},
    )

    queued_jobs = get_jobs_by_status("QUEUED")

    for job in queued_jobs:
        await run_job(
            job["attribution_id"],
            job["request"],
        )
