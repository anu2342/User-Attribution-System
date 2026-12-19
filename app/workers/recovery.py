
import logging

from app.database.jobs import JobRepository

logger = logging.getLogger(__name__)


def recover_interrupted_jobs(repository: JobRepository):
    interrupted = repository.list_interrupted_jobs()

    if interrupted:
        logger.warning(
            "Found %s interrupted attribution jobs",
            len(interrupted),
        )

        repository.requeue_interrupted_jobs()

    return len(interrupted)
