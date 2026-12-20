
import json
import sqlite3

from pathlib import Path

from app.database.jobs import DATABASE_PATH


def get_manifest_connection(db_path=DATABASE_PATH):
    connection = sqlite3.connect(db_path, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_manifest_database(db_path=DATABASE_PATH):
    with get_manifest_connection(db_path) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence_manifests (
                evidence_id TEXT PRIMARY KEY,
                manifest_json TEXT NOT NULL,
                signature TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def save_manifest(signed, db_path=DATABASE_PATH):
    import datetime

    evidence_id = signed.manifest["evidence_id"]

    with get_manifest_connection(db_path) as connection:
        connection.execute("""
            INSERT INTO evidence_manifests (
                evidence_id,
                manifest_json,
                signature,
                algorithm,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(evidence_id) DO UPDATE SET
                manifest_json = excluded.manifest_json,
                signature = excluded.signature,
                algorithm = excluded.algorithm,
                created_at = excluded.created_at
        """, (
            evidence_id,
            json.dumps(signed.manifest, sort_keys=True),
            signed.signature,
            signed.algorithm,
            datetime.datetime.now(
                datetime.timezone.utc
            ).isoformat(),
        ))


def load_manifest(evidence_id, db_path=DATABASE_PATH):
    from app.security.evidence_signing import SignedEvidenceManifest

    with get_manifest_connection(db_path) as connection:
        row = connection.execute("""
            SELECT manifest_json, signature, algorithm
            FROM evidence_manifests
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

    if row is None:
        return None

    return SignedEvidenceManifest(
        manifest=json.loads(row["manifest_json"]),
        signature=row["signature"],
        algorithm=row["algorithm"],
    )
def load_all_manifests(db_path=DATABASE_PATH):
    from app.security.evidence_signing import SignedEvidenceManifest

    with get_manifest_connection(db_path) as connection:
        rows = connection.execute("""
            SELECT evidence_id, manifest_json, signature, algorithm
            FROM evidence_manifests
        """).fetchall()

    return {
        row["evidence_id"]: SignedEvidenceManifest(
            manifest=json.loads(row["manifest_json"]),
            signature=row["signature"],
            algorithm=row["algorithm"],
        )
        for row in rows
    }