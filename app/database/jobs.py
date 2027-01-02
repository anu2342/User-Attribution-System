
import json
import os
import sqlite3
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path


DATABASE_PATH = Path(
    os.environ.get(
        "UAS_JOB_DATABASE_PATH",
        str(Path(__file__).resolve().parents[2] / "uas_jobs.db"),
    )
).expanduser().resolve()


def get_connection(db_path=DATABASE_PATH):
    connection = sqlite3.connect(
        db_path,
        timeout=10,
    )
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database(db_path=DATABASE_PATH):
    with get_connection(db_path) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS attribution_jobs (
                attribution_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                request_json TEXT NOT NULL,
                result_json TEXT,
                error_message TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)


        connection.execute("BEGIN IMMEDIATE")

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(attribution_jobs)"
            )
        }

        if "lease_token" not in columns:
            connection.execute(
                "ALTER TABLE attribution_jobs ADD COLUMN lease_token TEXT"
            )

        if "lease_expires_at" not in columns:
            connection.execute(
                "ALTER TABLE attribution_jobs ADD COLUMN lease_expires_at REAL"
            )

        if "attempt_count" not in columns:
            connection.execute(
                "ALTER TABLE attribution_jobs "
                "ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0"
            )

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_uas_job_status
            ON attribution_jobs(status)
        """)



def create_job(attribution_id, request_data, db_path=DATABASE_PATH):
    now = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as connection:
        connection.execute("""
            INSERT INTO attribution_jobs (
                attribution_id,
                status,
                request_json,
                result_json,
                error_message,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, NULL, NULL, ?, ?)
        """, (
            attribution_id,
            "QUEUED",
            json.dumps(request_data),
            now,
            now,
        ))


def update_job(
    attribution_id,
    status,
    result=None,
    error_message=None,
    db_path=DATABASE_PATH,
):
    now = datetime.now(timezone.utc).isoformat()

    result_json = (
        json.dumps(result)
        if result is not None
        else None
    )

    with get_connection(db_path) as connection:
        cursor = connection.execute("""
            UPDATE attribution_jobs
            SET status = ?,
                result_json = ?,
                error_message = ?,
                updated_at = ?
            WHERE attribution_id = ?
              AND lease_token IS NULL
        """, (
            status,
            result_json,
            error_message,
            now,
            attribution_id,
        ))

        if cursor.rowcount == 0:
            raise KeyError(attribution_id)


def get_job(attribution_id, db_path=DATABASE_PATH):
    with get_connection(db_path) as connection:
        row = connection.execute("""
            SELECT *
            FROM attribution_jobs
            WHERE attribution_id = ?
        """, (attribution_id,)).fetchone()

    if row is None:
        return None

    return {
        "attribution_id": row["attribution_id"],
        "status": row["status"],
        "request": json.loads(row["request_json"]),
        "result": (
            json.loads(row["result_json"])
            if row["result_json"]
            else None
        ),
        "error_message": row["error_message"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def get_jobs_by_status(status, db_path=DATABASE_PATH):
    with get_connection(db_path) as connection:
        rows = connection.execute("""
            SELECT attribution_id, request_json
            FROM attribution_jobs
            WHERE status = ?
        """, (status,)).fetchall()

    return [
        {
            "attribution_id": row["attribution_id"],
            "request": json.loads(row["request_json"]),
        }
        for row in rows
    ]


def recover_interrupted_jobs(db_path=DATABASE_PATH):
    now = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as connection:
        cursor = connection.execute("""
            UPDATE attribution_jobs
            SET status = 'QUEUED',
                error_message = 'Recovered after application restart.',
                updated_at = ?
            WHERE status = 'RUNNING'
              AND lease_token IS NULL
        """, (now,))

        return cursor.rowcount


MAX_PENDING_JOBS = 100


class QueueCapacityExceeded(Exception):
    pass


class DuplicateEventConflict(Exception):
    pass


def create_or_get_job(
    attribution_id, request_data, db_path=DATABASE_PATH
):
    now = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        rows = connection.execute("""
            SELECT attribution_id, status, request_json
            FROM attribution_jobs
            WHERE json_extract(request_json, '$.host_id') = ?
              AND json_extract(request_json, '$.event_id') = ?
        """, (
            request_data["host_id"],
            request_data["event_id"],
        )).fetchall()

        if rows:
            if len(rows) != 1:
                raise DuplicateEventConflict(
                    "Multiple existing jobs for this host and event"
                )

            row = rows[0]

            if json.loads(row["request_json"]) != request_data:
                raise DuplicateEventConflict(
                    "Event ID already exists with a different request"
                )

            return row["attribution_id"], row["status"], False

        pending = connection.execute("""
            SELECT COUNT(*)
            FROM attribution_jobs
            WHERE status IN ('QUEUED', 'RUNNING')
        """).fetchone()[0]

        if pending >= MAX_PENDING_JOBS:
            raise QueueCapacityExceeded(
                "Attribution queue capacity reached"
            )

        connection.execute("""
            INSERT INTO attribution_jobs (
                attribution_id, status, request_json,
                result_json, error_message, created_at, updated_at
            )
            VALUES (?, 'QUEUED', ?, NULL, NULL, ?, ?)
        """, (
            attribution_id,
            json.dumps(request_data),
            now,
            now,
        ))

        return attribution_id, "QUEUED", True


def claim_job(attribution_id, db_path=DATABASE_PATH):
    """Atomically transition one queued job to running."""
    now = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as connection:
        cursor = connection.execute("""
            UPDATE attribution_jobs
            SET status = 'RUNNING',
                error_message = NULL,
                updated_at = ?
            WHERE attribution_id = ?
              AND status = 'QUEUED'
        """, (now, attribution_id))

        return cursor.rowcount == 1


def database_ready(db_path=DATABASE_PATH):
    """Check that the job database and required table are readable."""
    try:
        with get_connection(db_path) as connection:
            connection.execute("""
                SELECT attribution_id
                FROM attribution_jobs
                LIMIT 1
            """).fetchone()

        return True

    except sqlite3.Error:
        return False


MAX_DATABASE_RUNNING_JOBS = 2
JOB_LEASE_SECONDS = 360
MAX_JOB_ATTEMPTS = 3


def claim_leased_job(attribution_id, db_path=DATABASE_PATH):
    """Claim a queued job with a unique ownership token."""

    token = uuid.uuid4().hex

    with get_connection(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        now = time.time()

        running = connection.execute("""
            SELECT COUNT(*)
            FROM attribution_jobs
            WHERE status = 'RUNNING'
        """).fetchone()[0]

        if running >= MAX_DATABASE_RUNNING_JOBS:
            return None

        cursor = connection.execute("""
            UPDATE attribution_jobs
            SET status = 'RUNNING',
                lease_token = ?,
                lease_expires_at = ?,
                attempt_count = attempt_count + 1,
                error_message = NULL,
                updated_at = ?
            WHERE attribution_id = ?
              AND status = 'QUEUED'
              AND attempt_count < ?
        """, (
            token,
            now + JOB_LEASE_SECONDS,
            datetime.now(timezone.utc).isoformat(),
            attribution_id,
            MAX_JOB_ATTEMPTS,
        ))

        return token if cursor.rowcount == 1 else None


def finish_leased_job(
    attribution_id,
    token,
    status,
    result=None,
    error_message=None,
    db_path=DATABASE_PATH,
):
    """Only the current, unexpired lease owner may publish a result."""

    if status not in {"COMPLETED", "PARTIAL", "FAILED"}:
        raise ValueError("Invalid terminal job status")

    if not isinstance(token, str) or not token:
        raise ValueError("Invalid lease token")

    with get_connection(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        cursor = connection.execute("""
            UPDATE attribution_jobs
            SET status = ?,
                result_json = ?,
                error_message = ?,
                lease_token = NULL,
                lease_expires_at = NULL,
                updated_at = ?
            WHERE attribution_id = ?
              AND status = 'RUNNING'
              AND lease_token = ?
              AND lease_expires_at > ?
        """, (
            status,
            json.dumps(result) if result is not None else None,
            error_message,
            datetime.now(timezone.utc).isoformat(),
            attribution_id,
            token,
            time.time(),
        ))

        return cursor.rowcount == 1


def recover_expired_leases(db_path=DATABASE_PATH):
    """Recover expired leases with bounded execution attempts."""

    with get_connection(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        now = time.time()
        updated = datetime.now(timezone.utc).isoformat()

        exhausted = connection.execute("""
            UPDATE attribution_jobs
            SET status = 'FAILED',
                lease_token = NULL,
                lease_expires_at = NULL,
                result_json = NULL,
                error_message = 'Maximum worker attempts exhausted.',
                updated_at = ?
            WHERE status = 'RUNNING'
              AND lease_token IS NOT NULL
              AND lease_expires_at <= ?
              AND attempt_count >= ?
        """, (
            updated,
            now,
            MAX_JOB_ATTEMPTS,
        )).rowcount

        recovered = connection.execute("""
            UPDATE attribution_jobs
            SET status = 'QUEUED',
                lease_token = NULL,
                lease_expires_at = NULL,
                result_json = NULL,
                error_message = 'Expired worker lease recovered.',
                updated_at = ?
            WHERE status = 'RUNNING'
              AND lease_token IS NOT NULL
              AND lease_expires_at <= ?
              AND attempt_count < ?
        """, (
            updated,
            now,
            MAX_JOB_ATTEMPTS,
        )).rowcount

        return recovered + exhausted
