import sqlite3

import pytest

from app.database import jobs
from app.workers import worker


@pytest.fixture
def database(tmp_path, monkeypatch):
    path = tmp_path / "worker-leases.db"

    jobs.initialize_database(path)

    monkeypatch.setattr(
        worker, "claim_leased_job",
        lambda job: jobs.claim_leased_job(job, path),
    )

    monkeypatch.setattr(
        worker, "finish_leased_job",
        lambda job, token, status, **kwargs:
            jobs.finish_leased_job(
                job, token, status,
                db_path=path, **kwargs
            ),
    )

    monkeypatch.setattr(
        worker, "recover_expired_leases",
        lambda: jobs.recover_expired_leases(path),
    )

    monkeypatch.setattr(
        worker, "get_jobs_by_status",
        lambda status: jobs.get_jobs_by_status(
            status, path
        ),
    )

    return path


def create(database, identifier):
    jobs.create_job(
        identifier,
        {
            "host_id": "HOST-001",
            "event_id": identifier,
        },
        database,
    )


@pytest.mark.asyncio
async def test_deferred_job_remains_queued(database):
    for identifier in ("A", "B", "C"):
        create(database, identifier)

    assert jobs.claim_leased_job("A", database)
    assert jobs.claim_leased_job("B", database)

    await worker.process_attribution_job("C", {})

    assert jobs.get_job(
        "C", database
    )["status"] == "QUEUED"


@pytest.mark.asyncio
async def test_active_worker_not_reset(database):
    create(database, "ACTIVE")

    assert jobs.claim_leased_job("ACTIVE", database)

    await worker.recover_pending_jobs()

    assert jobs.get_job(
        "ACTIVE", database
    )["status"] == "RUNNING"


@pytest.mark.asyncio
async def test_expired_worker_recovered(database):
    create(database, "EXPIRED")

    old_token = jobs.claim_leased_job(
        "EXPIRED", database
    )

    with sqlite3.connect(database) as connection:
        connection.execute("""
            UPDATE attribution_jobs
            SET lease_expires_at = 0
            WHERE attribution_id = 'EXPIRED'
        """)

    await worker.recover_pending_jobs()

    # The intentionally incomplete request must fail
    # validation under the newly acquired lease.
    assert jobs.get_job(
        "EXPIRED", database
    )["status"] == "FAILED"

    assert not jobs.finish_leased_job(
        "EXPIRED",
        old_token,
        "COMPLETED",
        db_path=database,
    )


@pytest.mark.asyncio
async def test_deferred_job_retried_after_capacity_release(
    database,
):
    for identifier in ("A", "B", "C"):
        create(database, identifier)

    token = jobs.claim_leased_job("A", database)
    assert jobs.claim_leased_job("B", database)

    await worker.recover_pending_jobs()

    assert jobs.get_job(
        "C", database
    )["status"] == "QUEUED"

    assert jobs.finish_leased_job(
        "A", token, "FAILED", db_path=database
    )

    await worker.recover_pending_jobs()

    # Invalid fixture request demonstrates that the
    # deferred job was claimed and processed.
    assert jobs.get_job(
        "C", database
    )["status"] == "FAILED"

    assert jobs.get_job(
        "B", database
    )["status"] == "RUNNING"
