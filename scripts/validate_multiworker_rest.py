"""Validate concurrent REST requests and forced API shutdown."""

import asyncio
import json
import os
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from dotenv import dotenv_values
from benchmark_rest_api import ROOT, available_port, payload
from validate_rest_recovery import wait_ready, wait_terminal

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption,
)


def main():
    report = {}

    with tempfile.TemporaryDirectory(
        prefix="uas-multiworker-"
    ) as directory:

        workspace = Path(directory)
        database = workspace / "jobs.db"
        port = available_port()
        key = secrets.token_hex(32)

        private = Ed25519PrivateKey.generate()
        private_path = workspace / "private.pem"
        public_path = workspace / "public.pem"

        private_path.write_bytes(private.private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
        ))
        private_path.chmod(0o600)

        public_path.write_bytes(private.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ))

        env = os.environ.copy()

        for name, value in dotenv_values(ROOT / ".env").items():
            if value is not None:
                env.setdefault(name, value)

        env.update({
            "UAS_JOB_DATABASE_PATH": str(database),
            "UAS_API_KEY": key,
            "UAS_ALLOWED_HOSTS": "HOST-001",
            "UAS_LINUX_COLLECTOR_PRIVATE_KEY": str(private_path),
            "UAS_LINUX_COLLECTOR_PUBLIC_KEY": str(public_path),
            "PYTHONPATH": str(ROOT),
        })

        processes = []
        log = (workspace / "server.log").open("w")

        def start_server():
            process = subprocess.Popen(
                [
                    sys.executable, "-m", "uvicorn",
                    "app.main:app",
                    "--host", "127.0.0.1",
                    "--port", str(port),
                    "--workers", "2",
                    "--no-access-log"
                ],
                cwd=workspace,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True
            )

            processes.append(process)
            return process

        def kill_server(process):
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=15)

        async def validate():
            server = start_server()

            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{port}",
                headers={"X-API-Key": key},
                timeout=30,
                trust_env=False
            ) as client:

                await wait_ready(client)

                request = payload(27001)

                responses = await asyncio.gather(*[
                    client.post(
                        "/v1/user-attributions",
                        json=request
                    )
                    for _ in range(12)
                ])

                assert all(
                    r.status_code == 202 for r in responses
                )

                identifiers = {
                    r.json()["attribution_id"]
                    for r in responses
                }

                assert len(identifiers) == 1

                identifier = identifiers.pop()

                result = await wait_terminal(
                    client, identifier
                )

                assert result["status"] == "PARTIAL"

                with sqlite3.connect(database) as conn:
                    row = conn.execute(
                        "SELECT attempt_count, lease_token "
                        "FROM attribution_jobs "
                        "WHERE attribution_id=?",
                        (identifier,)
                    ).fetchone()

                assert row == (1, None)

                print("12 CONCURRENT DUPLICATES: PASSED")
                print("SINGLE JOB EXECUTION: PASSED")

                report["concurrent_duplicates"] = 12
                report["single_execution"] = "PASSED"

                peak = 0
                running_id = None

                async def submit(index):
                    response = await client.post(
                        "/v1/user-attributions",
                        json=payload(28000 + index)
                    )
                    assert response.status_code == 202
                    return response.json()["attribution_id"]

                pending = asyncio.gather(*[
                    submit(i) for i in range(12)
                ])

                deadline = time.monotonic() + 30

                while time.monotonic() < deadline:
                    with sqlite3.connect(database) as conn:
                        rows = conn.execute(
                            "SELECT attribution_id "
                            "FROM attribution_jobs "
                            "WHERE status='RUNNING'"
                        ).fetchall()

                    peak = max(peak, len(rows))
                    assert len(rows) <= 2

                    if rows and pending.done():
                        running_id = rows[0][0]
                        break

                    await asyncio.sleep(0.02)

                submitted = await pending

                assert running_id in submitted

                print("OBSERVED RUNNING JOBS:", peak)

                kill_server(server)

                assert server.returncode == -signal.SIGKILL

                print("ACTUAL API PROCESS GROUP SIGKILL: PASSED")

                with sqlite3.connect(database) as conn:
                    row = conn.execute(
                        "SELECT status, lease_token, attempt_count "
                        "FROM attribution_jobs "
                        "WHERE attribution_id=?",
                        (running_id,)
                    ).fetchone()

                    assert row[0] == "RUNNING"
                    assert row[1]
                    assert row[2] == 1

                    old_token = row[1]

                    # Accelerate recovery in this temporary DB.
                    conn.execute(
                        "UPDATE attribution_jobs "
                        "SET lease_expires_at=0 "
                        "WHERE status='RUNNING'"
                    )

                start_server()
                await wait_ready(client)

                recovered = await wait_terminal(
                    client, running_id
                )

                assert recovered["status"] == "PARTIAL"
                assert recovered["result"]["actor"] is None

                with sqlite3.connect(database) as conn:
                    row = conn.execute(
                        "SELECT attempt_count, lease_token "
                        "FROM attribution_jobs "
                        "WHERE attribution_id=?",
                        (running_id,)
                    ).fetchone()

                assert row == (2, None)

                print("CRASHED REST JOB RECOVERY: PASSED")

                for job_id in submitted:
                    terminal = await wait_terminal(
                        client, job_id
                    )
                    assert terminal["status"] == "PARTIAL"

                persisted = await client.get(
                    f"/v1/user-attributions/{identifier}"
                )

                assert persisted.status_code == 200
                assert persisted.json() == result

                print("ALL 12 SUBMITTED JOBS RECOVERED OR COMPLETED")
                print("PREVIOUS RESULT PERSISTENCE: PASSED")

                report.update({
                    "configured_uvicorn_workers": 2,
                    "observed_peak_running_jobs": peak,
                    "actual_api_process_group_crash": "PASSED",
                    "crashed_rest_job_recovery": "PASSED",
                    "recovery_attempt_count": 2,
                    "submitted_jobs_completed": 12,
                    "previous_result_persistence": "PASSED"
                })

        try:
            asyncio.run(validate())

        except Exception:
            log.flush()
            print((workspace / "server.log").read_text(
                errors="replace"
            )[-6000:])
            raise

        finally:
            for process in processes:
                if process.poll() is None:
                    kill_server(process)
            log.close()

    report["scope"] = (
        "Two-worker Uvicorn REST deployment, isolated SQLite "
        "database, actual SIGKILL of the test process group "
        "and accelerated lease expiry. Not a power-loss test."
    )

    output = ROOT / "docs/MULTIWORKER_REST_VALIDATION.json"
    output.write_text(json.dumps(report, indent=2) + "\n")

    print("MULTIWORKER REST VALIDATION: PASSED")


if __name__ == "__main__":
    main()
