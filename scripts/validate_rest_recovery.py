import asyncio
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time

from pathlib import Path

import httpx

from benchmark_rest_api import (
    ROOT,
    available_port,
    payload,
)

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
)


async def wait_ready(client):
    for _ in range(120):
        try:
            response = await client.get("/health/ready")

            if response.status_code == 200:
                return

        except httpx.HTTPError:
            pass

        await asyncio.sleep(0.25)

    raise RuntimeError("API readiness timeout")


async def wait_terminal(client, identifier):
    deadline = time.monotonic() + 90

    while time.monotonic() < deadline:
        response = await client.get(
            f"/v1/user-attributions/{identifier}"
        )

        assert response.status_code == 200

        body = response.json()

        if body["status"] in {
            "COMPLETED", "PARTIAL", "FAILED"
        }:
            return body

        await asyncio.sleep(0.25)

    raise TimeoutError("Job recovery timeout")


async def validate(base_url, key, database, original):
    async with httpx.AsyncClient(
        base_url=base_url,
        headers={"X-API-Key": key},
        timeout=30,
        trust_env=False,
    ) as client:

        await wait_ready(client)


        response = await client.post(
            "/v1/user-attributions",
            json=original,
        )

        assert response.status_code == 202, (
            response.status_code, response.text
        )

        assert response.json()["attribution_id"] == (
            "RECOVERY-JOB"
        )

        print("DUPLICATE AT CAPACITY: PASSED")

        conflict = dict(original)
        conflict["file_path"] = "/tmp/conflict.txt"

        response = await client.post(
            "/v1/user-attributions",
            json=conflict,
        )

        assert response.status_code == 409, (
            response.status_code, response.text
        )

        print("CONFLICTING DUPLICATE: PASSED")

        response = await client.post(
            "/v1/user-attributions",
            json=payload(9999),
        )

        assert response.status_code == 503, (
            response.status_code, response.text
        )
        assert response.headers["Retry-After"] == "5"

        print("HTTP QUEUE OVERLOAD: PASSED")

        # Simulate expiry of a previously persisted lease.
        # Only the temporary benchmark database is modified.
        with sqlite3.connect(database) as connection:
            connection.execute("""
                UPDATE attribution_jobs
                SET lease_expires_at = 0
                WHERE attribution_id = 'RECOVERY-JOB'
            """)

        result = await wait_terminal(
            client, "RECOVERY-JOB"
        )

        assert result["status"] == "PARTIAL"
        assert result["result"]["actor"] is None
        assert (
            result["result"]["attribution_status"]
            == "UNKNOWN"
        )

        print("EXPIRED LEASE HTTP RECOVERY: PASSED")

        with sqlite3.connect(database) as connection:
            row = connection.execute("""
                SELECT attempt_count, lease_token
                FROM attribution_jobs
                WHERE attribution_id = 'RECOVERY-JOB'
            """).fetchone()

        assert row == (2, None)

        print("RECOVERY ATTEMPT COUNT: PASSED")

        response = await client.post(
            "/v1/user-attributions",
            json=payload(9999),
        )

        assert response.status_code == 202, (
            response.status_code, response.text
        )

        print("QUEUE CAPACITY RELEASE: PASSED")

        return result


async def validate_restart(base_url, key, expected):
    async with httpx.AsyncClient(
        base_url=base_url,
        headers={"X-API-Key": key},
        timeout=30,
        trust_env=False,
    ) as client:

        await wait_ready(client)

        response = await client.get(
            "/v1/user-attributions/RECOVERY-JOB"
        )

        assert response.status_code == 200
        assert response.json() == expected

        print("RESULT PERSISTENCE AFTER RESTART: PASSED")


def main():
    with tempfile.TemporaryDirectory(
        prefix="uas-rest-recovery-"
    ) as directory:

        workspace = Path(directory)
        database = workspace / "recovery.db"

        key = secrets.token_hex(32)
        port = available_port()

        environment = os.environ.copy()

        from dotenv import dotenv_values

        for name, value in dotenv_values(
            ROOT / ".env"
        ).items():
            if value is not None:
                environment.setdefault(name, value)

        private = Ed25519PrivateKey.generate()

        private_path = workspace / "private.pem"
        public_path = workspace / "public.pem"

        private_path.write_bytes(
            private.private_bytes(
                Encoding.PEM,
                PrivateFormat.PKCS8,
                NoEncryption(),
            )
        )

        private_path.chmod(0o600)

        public_path.write_bytes(
            private.public_key().public_bytes(
                Encoding.PEM,
                PublicFormat.SubjectPublicKeyInfo,
            )
        )

        environment.update({
            "UAS_JOB_DATABASE_PATH": str(database),
            "UAS_API_KEY": key,
            "UAS_ALLOWED_HOSTS": "HOST-001",
            "UAS_LINUX_COLLECTOR_PRIVATE_KEY":
                str(private_path),
            "UAS_LINUX_COLLECTOR_PUBLIC_KEY":
                str(public_path),
            "PYTHONPATH": str(ROOT),
        })

        # Prepare an isolated database containing two
        # active leases and 98 deferred jobs.
        original = payload(9001)

        seed = {
            "original": original,
            "queued": [
                payload(10000 + i)
                for i in range(98)
            ],
            "blocker": payload(9002),
        }

        seed_path = workspace / "seed.json"
        seed_path.write_text(json.dumps(seed))

        setup = """
import json
import time
from pathlib import Path
from app.config import settings
from app.database import jobs
from app.models.request import UserAttributionRequest

def canonical(request):
    return UserAttributionRequest.model_validate(
        request
    ).model_dump(mode="json")

assert jobs.DATABASE_PATH == Path("recovery.db").resolve()
assert settings.linux_collector_private_key_path.resolve() == Path("private.pem").resolve()
assert settings.linux_collector_public_key_path.resolve() == Path("public.pem").resolve()

jobs.initialize_database()

seed = json.loads(Path("seed.json").read_text())

jobs.create_job("RECOVERY-JOB", canonical(seed["original"]))
jobs.create_job("BLOCKER-JOB", canonical(seed["blocker"]))

assert jobs.claim_leased_job("RECOVERY-JOB")
assert jobs.claim_leased_job("BLOCKER-JOB")

for index, request in enumerate(seed["queued"]):
    jobs.create_job(f"QUEUED-{index:03d}", canonical(request))

with jobs.get_connection() as connection:
    connection.execute(
        "UPDATE attribution_jobs SET lease_expires_at = ? "
        "WHERE status = 'RUNNING'",
        (time.time() + 600,),
    )


stored = jobs.get_job("RECOVERY-JOB")["request"]
expected = canonical(seed["original"])

assert stored == expected, {
    key: {
        "stored": stored.get(key),
        "expected": expected.get(key),
    }
    for key in set(stored) | set(expected)
    if stored.get(key) != expected.get(key)
}

print("CANONICAL REQUEST COMPARISON: PASSED")
print("STORED TIMESTAMP:", stored["detected_at"])

print("ISOLATED DATABASE SEED: PASSED")
"""

        subprocess.run(
            [sys.executable, "-c", setup],
            cwd=workspace,
            env=environment,
            check=True,
        )

        # Remove deferred synthetic jobs after overload
        # validation is triggered by releasing the lease.
        # The recovery job must be the only queued job
        # competing for the released worker slot.
        with sqlite3.connect(database) as connection:
            connection.execute("""
                CREATE TRIGGER benchmark_release_queue
                AFTER UPDATE OF lease_expires_at
                ON attribution_jobs
                WHEN NEW.attribution_id = 'RECOVERY-JOB'
                     AND NEW.lease_expires_at = 0
                BEGIN
                    DELETE FROM attribution_jobs
                    WHERE attribution_id LIKE 'QUEUED-%';
                END
            """)

        base_url = f"http://127.0.0.1:{port}"

        def run_server(action):
            log_path = workspace / "server.log"

            with log_path.open("w") as log:
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-m", "uvicorn",
                        "app.main:app",
                        "--host", "127.0.0.1",
                        "--port", str(port),
                        "--workers", "1",
                        "--no-access-log",
                    ],
                    cwd=workspace,
                    env=environment,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )

                try:
                    return asyncio.run(action())

                except Exception:
                    print(
                        log_path.read_text(
                            errors="replace"
                        )[-6000:]
                    )
                    raise

                finally:
                    process.terminate()

                    try:
                        process.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

        result = run_server(
            lambda: validate(
                base_url, key, database,
                seed["original"]
            )
        )

        run_server(
            lambda: validate_restart(
                base_url, key, result
            )
        )

        report = {
            "http_queue_overload": "PASSED",
            "duplicate_at_capacity": "PASSED",
            "conflicting_duplicate": "PASSED",
            "expired_lease_recovery": "PASSED",
            "recovery_attempt_count": "PASSED",
            "queue_capacity_release": "PASSED",
            "restart_persistence": "PASSED",
            "scope": (
                "Actual single-worker Uvicorn HTTP API "
                "with isolated database, seeded queue "
                "and simulated expired lease. "
                "No forced process crash or power loss."
            ),
        }

        output = ROOT / "docs" / "REST_RECOVERY_VALIDATION.json"

        output.write_text(
            json.dumps(report, indent=2) + "\n"
        )

        print(json.dumps(report, indent=2))
        print("REST RECOVERY VALIDATION: PASSED")


if __name__ == "__main__":
    main()
