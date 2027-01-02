
import sys
import asyncio
import weakref
from app.workers.process_timeout import execute_with_timeout

JOB_TIMEOUT_SECONDS = 300
MAX_CONCURRENT_INVESTIGATIONS = 2

_loop_slots = weakref.WeakKeyDictionary()


def investigation_slots():
    loop = asyncio.get_running_loop()

    if loop not in _loop_slots:
        _loop_slots[loop] = asyncio.Semaphore(
            MAX_CONCURRENT_INVESTIGATIONS
        )

    return _loop_slots[loop]

from app.models.request import (
    UserAttributionRequest,
    OperatingSystem,
)

from app.database.jobs import (
    finish_leased_job,
    claim_leased_job,
    get_jobs_by_status,
    recover_expired_leases,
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


_slot_owners = weakref.WeakSet()


async def run_investigation(request):
    current = asyncio.current_task()

    if current in _slot_owners:
        return await _execute_investigation(request)

    async with investigation_slots():
        return await _execute_investigation(request)


async def _execute_investigation(request):
    return await execute_with_timeout(
        isolated_investigation,
        args=(request.model_dump(mode="json"),),
        timeout=JOB_TIMEOUT_SECONDS,
    )


async def process_attribution_job(attribution_id, request_data):
    async with investigation_slots():
        current = asyncio.current_task()
        _slot_owners.add(current)

        try:
            await process_claimed_job(
                attribution_id, request_data
            )
        finally:
            _slot_owners.discard(current)


async def process_claimed_job(attribution_id, request_data):

    logger.info(
        "Attribution job started",
        extra={"attribution_id": attribution_id},
    )

    token = None

    try:
        token = claim_leased_job(attribution_id)

        if not token:
            logger.info(
                "Job claim skipped",
                extra={"attribution_id": attribution_id},
            )
            return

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

        published = finish_leased_job(
            attribution_id,
            token,
            result.status.value,
            result=result_data,
        )

        if not published:
            logger.warning(
                "Stale worker result rejected",
                extra={"attribution_id": attribution_id},
            )
            return

        logger.info(
            "Attribution job completed",
            extra={
                "attribution_id": attribution_id,
                "status": result.status.value,
                "attribution_status": result.attribution_status.value,
            },
        )

    except asyncio.TimeoutError:
        if token:
            finish_leased_job(
                attribution_id,
                token,
                "FAILED",
                error_message="Attribution investigation timed out.",
            )
        logger.warning(
            "Attribution investigation timed out",
            extra={"attribution_id": attribution_id},
        )

    except Exception:
        if token:
            finish_leased_job(
                attribution_id,
                token,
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

    recovered_count = recover_expired_leases()

    logger.info(
        "Interrupted jobs recovered",
        extra={"recovered_count": recovered_count},
    )

    queued_jobs = get_jobs_by_status("QUEUED")

    async def recover_one(job):
        await run_job(
            job["attribution_id"],
            job["request"],
        )

    for offset in range(
        0, len(queued_jobs), MAX_CONCURRENT_INVESTIGATIONS
    ):
        batch = queued_jobs[
            offset:offset + MAX_CONCURRENT_INVESTIGATIONS
        ]

        await asyncio.gather(
            *(recover_one(job) for job in batch)
        )



RECOVERY_INTERVAL_SECONDS = 5


async def periodic_job_recovery():
    """Retry deferred jobs and recover expired worker leases."""

    while True:
        await recover_pending_jobs()
        await asyncio.sleep(RECOVERY_INTERVAL_SECONDS)
