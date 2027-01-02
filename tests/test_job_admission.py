from concurrent.futures import ThreadPoolExecutor

import pytest

from app.database import jobs


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "jobs.db"
    jobs.initialize_database(path)
    return path


def request(event_id):
    return {
        "host_id": "HOST-001",
        "event_id": event_id,
    }


def test_atomic_claim(database):
    jobs.create_job("JOB-001", request("EVENT-001"), database)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda _: jobs.claim_job("JOB-001", database),
            range(20),
        ))

    assert results.count(True) == 1
    assert results.count(False) == 19

    assert jobs.get_job(
        "JOB-001", database
    )["status"] == "RUNNING"


def test_missing_job_cannot_be_claimed(database):
    assert jobs.claim_job("MISSING", database) is False


@pytest.mark.parametrize(
    "status",
    ["COMPLETED", "PARTIAL", "FAILED"],
)
def test_terminal_job_cannot_be_claimed(database, status):
    jobs.create_job("JOB-001", request("EVENT-001"), database)
    jobs.update_job("JOB-001", status, db_path=database)

    assert jobs.claim_job("JOB-001", database) is False


def test_queue_capacity(database, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_PENDING_JOBS", 2)

    jobs.create_or_get_job(
        "JOB-001", request("EVENT-001"), database
    )

    jobs.create_or_get_job(
        "JOB-002", request("EVENT-002"), database
    )

    with pytest.raises(jobs.QueueCapacityExceeded):
        jobs.create_or_get_job(
            "JOB-003", request("EVENT-003"), database
        )

    assert jobs.get_job("JOB-003", database) is None


def test_duplicate_allowed_when_queue_full(database, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_PENDING_JOBS", 1)

    payload = request("EVENT-001")

    jobs.create_or_get_job("JOB-001", payload, database)

    result = jobs.create_or_get_job(
        "JOB-002", payload, database
    )

    assert result == ("JOB-001", "QUEUED", False)


def test_terminal_job_releases_capacity(database, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_PENDING_JOBS", 1)

    jobs.create_or_get_job(
        "JOB-001", request("EVENT-001"), database
    )

    jobs.update_job(
        "JOB-001", "COMPLETED", db_path=database
    )

    result = jobs.create_or_get_job(
        "JOB-002", request("EVENT-002"), database
    )

    assert result == ("JOB-002", "QUEUED", True)


def test_concurrent_queue_admission(database, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_PENDING_JOBS", 5)

    def submit(number):
        try:
            jobs.create_or_get_job(
                f"JOB-{number}",
                request(f"EVENT-{number}"),
                database,
            )
            return True

        except jobs.QueueCapacityExceeded:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(submit, range(20)))

    assert results.count(True) == 5
    assert results.count(False) == 15


def test_recovered_job_can_be_claimed(database):
    jobs.create_job("JOB-001", request("EVENT-001"), database)

    assert jobs.claim_job("JOB-001", database)
    assert jobs.recover_interrupted_jobs(database) == 1
    assert jobs.claim_job("JOB-001", database)


def test_database_readiness(database):
    assert jobs.database_ready(database) is True


def test_uninitialized_database_not_ready(tmp_path):
    assert jobs.database_ready(
        tmp_path / "uninitialized.db"
    ) is False
