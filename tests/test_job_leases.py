import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.database import jobs


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "leases.db"
    jobs.initialize_database(path)
    return path


def create(database, job_id):
    jobs.create_job(
        job_id,
        {
            "host_id": "HOST-001",
            "event_id": job_id,
        },
        database,
    )


def expire(database, job_id):
    with sqlite3.connect(database) as connection:
        connection.execute("""
            UPDATE attribution_jobs
            SET lease_expires_at = 0
            WHERE attribution_id = ?
        """, (job_id,))


def test_unique_lease_owner(database):
    create(database, "JOB-001")

    with ThreadPoolExecutor(max_workers=8) as pool:
        tokens = list(pool.map(
            lambda _: jobs.claim_leased_job(
                "JOB-001", database
            ),
            range(20),
        ))

    assert len([token for token in tokens if token]) == 1


def test_database_concurrency_limit(database):
    identifiers = [f"JOB-{i}" for i in range(10)]

    for identifier in identifiers:
        create(database, identifier)

    with ThreadPoolExecutor(max_workers=8) as pool:
        tokens = list(pool.map(
            lambda identifier: jobs.claim_leased_job(
                identifier, database
            ),
            identifiers,
        ))

    assert len([token for token in tokens if token]) == 2

    assert len(
        jobs.get_jobs_by_status("RUNNING", database)
    ) == 2


def test_active_lease_not_recovered(database):
    create(database, "JOB-001")

    assert jobs.claim_leased_job("JOB-001", database)
    assert jobs.recover_expired_leases(database) == 0

    assert jobs.get_job(
        "JOB-001", database
    )["status"] == "RUNNING"


def test_expired_lease_recovered(database):
    create(database, "JOB-001")

    assert jobs.claim_leased_job("JOB-001", database)

    expire(database, "JOB-001")

    assert jobs.recover_expired_leases(database) == 1

    assert jobs.get_job(
        "JOB-001", database
    )["status"] == "QUEUED"


def test_stale_worker_cannot_publish(database):
    create(database, "JOB-001")

    old_token = jobs.claim_leased_job(
        "JOB-001", database
    )

    expire(database, "JOB-001")

    assert jobs.recover_expired_leases(database) == 1

    new_token = jobs.claim_leased_job(
        "JOB-001", database
    )

    assert old_token != new_token

    assert not jobs.finish_leased_job(
        "JOB-001",
        old_token,
        "FAILED",
        db_path=database,
    )

    assert jobs.finish_leased_job(
        "JOB-001",
        new_token,
        "COMPLETED",
        result={"owner": "current"},
        db_path=database,
    )

    assert jobs.get_job(
        "JOB-001", database
    )["result"] == {"owner": "current"}


def test_wrong_token_rejected(database):
    create(database, "JOB-001")

    assert jobs.claim_leased_job("JOB-001", database)

    assert not jobs.finish_leased_job(
        "JOB-001",
        "invalid-token",
        "COMPLETED",
        db_path=database,
    )


def test_expired_owner_cannot_publish(database):
    create(database, "JOB-001")

    token = jobs.claim_leased_job(
        "JOB-001", database
    )

    expire(database, "JOB-001")

    assert not jobs.finish_leased_job(
        "JOB-001",
        token,
        "COMPLETED",
        db_path=database,
    )


def test_terminal_result_releases_capacity(database):
    for identifier in ("A", "B", "C"):
        create(database, identifier)

    token = jobs.claim_leased_job("A", database)

    assert jobs.claim_leased_job("B", database)
    assert jobs.claim_leased_job("C", database) is None

    assert jobs.finish_leased_job(
        "A",
        token,
        "COMPLETED",
        db_path=database,
    )

    assert jobs.claim_leased_job("C", database)


def test_duplicate_completion_rejected(database):
    create(database, "JOB-001")

    token = jobs.claim_leased_job(
        "JOB-001", database
    )

    assert jobs.finish_leased_job(
        "JOB-001",
        token,
        "COMPLETED",
        db_path=database,
    )

    assert not jobs.finish_leased_job(
        "JOB-001",
        token,
        "FAILED",
        db_path=database,
    )


def test_invalid_terminal_status(database):
    create(database, "JOB-001")

    token = jobs.claim_leased_job(
        "JOB-001", database
    )

    with pytest.raises(ValueError):
        jobs.finish_leased_job(
            "JOB-001",
            token,
            "RUNNING",
            db_path=database,
        )


def test_existing_database_migration(tmp_path):
    database = tmp_path / "legacy.db"

    with sqlite3.connect(database) as connection:
        connection.execute("""
            CREATE TABLE attribution_jobs (
                attribution_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                request_json TEXT NOT NULL,
                result_json TEXT,
                error_message TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            INSERT INTO attribution_jobs
            VALUES (
                'LEGACY-001',
                'COMPLETED',
                '{}',
                '{"preserved": true}',
                NULL,
                'old',
                'old'
            )
        """)

    jobs.initialize_database(database)
    jobs.initialize_database(database)

    assert jobs.get_job(
        "LEGACY-001", database
    )["result"] == {"preserved": True}

    create(database, "NEW-001")

    assert jobs.claim_leased_job(
        "NEW-001", database
    )


def test_legacy_update_cannot_overwrite_leased_job(database):
    create(database, "PROTECTED")

    token = jobs.claim_leased_job(
        "PROTECTED", database
    )

    assert token

    with pytest.raises(KeyError):
        jobs.update_job(
            "PROTECTED",
            "FAILED",
            db_path=database,
        )

    assert jobs.get_job(
        "PROTECTED", database
    )["status"] == "RUNNING"

    assert jobs.finish_leased_job(
        "PROTECTED",
        token,
        "COMPLETED",
        db_path=database,
    )


def test_legacy_recovery_preserves_active_lease(database):
    create(database, "PROTECTED")

    token = jobs.claim_leased_job(
        "PROTECTED", database
    )

    assert token

    assert jobs.recover_interrupted_jobs(database) == 0

    assert jobs.get_job(
        "PROTECTED", database
    )["status"] == "RUNNING"


def test_database_environment_override(tmp_path):
    import os
    import subprocess
    import sys

    isolated = tmp_path / "isolated.db"

    environment = os.environ.copy()

    environment["UAS_JOB_DATABASE_PATH"] = str(isolated)

    subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "from app.database.jobs import "
                "initialize_database, DATABASE_PATH; "
                "initialize_database(); "
                "print(DATABASE_PATH)"
            ),
        ],
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )

    assert isolated.is_file()

    assert jobs.database_ready(isolated)


def test_recovery_attempts_are_bounded(database):
    create(database, "RETRY")

    tokens = []

    for attempt in range(jobs.MAX_JOB_ATTEMPTS):
        token = jobs.claim_leased_job(
            "RETRY", database
        )

        assert token
        tokens.append(token)

        expire(database, "RETRY")

        assert jobs.recover_expired_leases(database) == 1

        state = jobs.get_job("RETRY", database)

        if attempt < jobs.MAX_JOB_ATTEMPTS - 1:
            assert state["status"] == "QUEUED"
        else:
            assert state["status"] == "FAILED"
            assert "exhausted" in state["error_message"]

    assert len(set(tokens)) == jobs.MAX_JOB_ATTEMPTS

    assert jobs.claim_leased_job(
        "RETRY", database
    ) is None

    assert jobs.recover_expired_leases(database) == 0


def test_attempt_count_persists_after_reinitialization(database):
    create(database, "PERSISTENT")

    assert jobs.claim_leased_job(
        "PERSISTENT", database
    )

    expire(database, "PERSISTENT")
    jobs.recover_expired_leases(database)

    jobs.initialize_database(database)

    with sqlite3.connect(database) as connection:
        count = connection.execute("""
            SELECT attempt_count
            FROM attribution_jobs
            WHERE attribution_id = 'PERSISTENT'
        """).fetchone()[0]

    assert count == 1


def test_failed_claim_does_not_consume_attempt(database):
    for identifier in ("A", "B", "C"):
        create(database, identifier)

    assert jobs.claim_leased_job("A", database)
    assert jobs.claim_leased_job("B", database)

    for _ in range(10):
        assert jobs.claim_leased_job(
            "C", database
        ) is None

    with sqlite3.connect(database) as connection:
        count = connection.execute("""
            SELECT attempt_count
            FROM attribution_jobs
            WHERE attribution_id = 'C'
        """).fetchone()[0]

    assert count == 0


def test_last_attempt_can_complete_successfully(database):
    create(database, "FINAL")

    for _ in range(jobs.MAX_JOB_ATTEMPTS - 1):
        assert jobs.claim_leased_job(
            "FINAL", database
        )

        expire(database, "FINAL")
        jobs.recover_expired_leases(database)

    token = jobs.claim_leased_job(
        "FINAL", database
    )

    assert token

    assert jobs.finish_leased_job(
        "FINAL",
        token,
        "COMPLETED",
        result={"success": True},
        db_path=database,
    )

    assert jobs.get_job(
        "FINAL", database
    )["status"] == "COMPLETED"
