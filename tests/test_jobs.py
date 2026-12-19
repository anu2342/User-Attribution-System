
from app.database.jobs import (
    initialize_database,
    create_job,
    update_job,
    get_job,
)


def test_create_and_retrieve_job(tmp_path):
    db_path = tmp_path / "test_jobs.db"

    initialize_database(db_path)

    create_job(
        "TEST-001",
        {"event_id": "EVENT-001"},
        db_path,
    )

    job = get_job("TEST-001", db_path)

    assert job is not None
    assert job["status"] == "QUEUED"
    assert job["request"]["event_id"] == "EVENT-001"
    assert job["result"] is None


def test_update_job_with_result(tmp_path):
    db_path = tmp_path / "test_jobs.db"

    initialize_database(db_path)

    create_job(
        "TEST-002",
        {"event_id": "EVENT-002"},
        db_path,
    )

    update_job(
        "TEST-002",
        "COMPLETED",
        result={"attribution_status": "UNKNOWN"},
        db_path=db_path,
    )

    job = get_job("TEST-002", db_path)

    assert job["status"] == "COMPLETED"
    assert job["result"]["attribution_status"] == "UNKNOWN"


def test_unknown_job_returns_none(tmp_path):
    db_path = tmp_path / "test_jobs.db"

    initialize_database(db_path)

    assert get_job("NOT-FOUND", db_path) is None
