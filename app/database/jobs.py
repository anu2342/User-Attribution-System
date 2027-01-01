
import json
import sqlite3

from datetime import datetime, timezone
from pathlib import Path


DATABASE_PATH = Path(__file__).resolve().parents[2] / "uas_jobs.db"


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
        """, (now,))

        return cursor.rowcount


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
