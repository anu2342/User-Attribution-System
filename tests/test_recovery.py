
from app.database.jobs import (
    initialize_database,
    create_job,
    update_job,
    get_job,
    recover_interrupted_jobs,
)


def test_running_job_is_recovered(tmp_path):
    db_path = tmp_path / "recovery.db"

    initialize_database(db_path)

    create_job(
        "JOB-001",
        {"event_id": "EVENT-001"},
        db_path,
    )

    update_job(
        "JOB-001",
        "RUNNING",
        db_path=db_path,
    )

    recovered = recover_interrupted_jobs(db_path)

    job = get_job("JOB-001", db_path)

    assert recovered == 1
    assert job["status"] == "QUEUED"
    assert job["error_message"] == (
        "Recovered after application restart."
    )


def test_completed_job_is_not_recovered(tmp_path):
    db_path = tmp_path / "recovery.db"

    initialize_database(db_path)

    create_job(
        "JOB-002",
        {"event_id": "EVENT-002"},
        db_path,
    )

    update_job(
        "JOB-002",
        "COMPLETED",
        result={"attribution_status": "UNKNOWN"},
        db_path=db_path,
    )

    recovered = recover_interrupted_jobs(db_path)

    job = get_job("JOB-002", db_path)

    assert recovered == 0
    assert job["status"] == "COMPLETED"
