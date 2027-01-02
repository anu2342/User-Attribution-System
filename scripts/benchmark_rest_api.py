import asyncio
import json
import math
import os
import platform
import resource
import secrets
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import httpx


ROOT = Path(__file__).resolve().parents[1]
TOTAL_JOBS = 30
CLIENT_CONCURRENCY = 10
TERMINAL = {"COMPLETED", "PARTIAL", "FAILED"}


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[
        max(0, math.ceil(len(ordered) * fraction) - 1)
    ]


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def payload(index):
    return {
        "schema_version": "1.0",
        "event_id": f"REST-BENCH-{index:04d}",
        "host_id": "HOST-001",
        "os": "LINUX",
        "detected_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "event_type": "MODIFIED",
        "file_path": f"/tmp/uas-benchmark-{index}.txt",
        "previous_path": None,
        "file_identity": None,
        "change_window": None,
        "evidence_refs": [],
        "process_attribution_id": None,
    }


async def benchmark(base_url, api_key, database):
    headers = {"X-API-Key": api_key}
    semaphore = asyncio.Semaphore(CLIENT_CONCURRENCY)

    latencies = []
    post_latencies = []
    get_latencies = []
    statuses = Counter()
    attribution_statuses = Counter()
    identifiers = set()
    peak_running = 0
    monitoring = True

    async def monitor():
        nonlocal peak_running

        while monitoring:
            try:
                with sqlite3.connect(
                    database, timeout=2
                ) as connection:
                    count = connection.execute("""
                        SELECT COUNT(*)
                        FROM attribution_jobs
                        WHERE status = 'RUNNING'
                    """).fetchone()[0]

                peak_running = max(
                    peak_running, count
                )

            except sqlite3.Error:
                pass

            await asyncio.sleep(0.05)

    async with httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        timeout=30,
        trust_env=False,
    ) as client:

        for _ in range(120):
            try:
                ready = await client.get("/health/ready")

                if ready.status_code == 200:
                    break

            except httpx.HTTPError:
                pass

            await asyncio.sleep(0.25)

        else:
            raise RuntimeError("API readiness failed")

        assert (
            await client.get("/health/live")
        ).status_code == 200

        async def execute(index):
            async with semaphore:
                started = time.perf_counter()
                data = payload(index)

                request_start = time.perf_counter()

                response = await client.post(
                    "/v1/user-attributions",
                    json=data,
                )

                post_latencies.append(
                    (time.perf_counter() - request_start)
                    * 1000
                )

                assert response.status_code == 202, (
                    response.status_code,
                    response.text,
                )

                identifier = response.json()[
                    "attribution_id"
                ]

                identifiers.add(identifier)

                deadline = time.monotonic() + 330

                while time.monotonic() < deadline:
                    request_start = time.perf_counter()

                    response = await client.get(
                        f"/v1/user-attributions/{identifier}"
                    )

                    get_latencies.append(
                        (
                            time.perf_counter()
                            - request_start
                        ) * 1000
                    )

                    assert response.status_code == 200

                    body = response.json()
                    status = body["status"]

                    if status in TERMINAL:
                        statuses[status] += 1

                        result = body.get("result")

                        if result:
                            attribution_statuses[
                                result["attribution_status"]
                            ] += 1

                            assert result["actor"] is None
                            assert (
                                result["attribution_status"]
                                != "VERIFIED"
                            )

                        latencies.append(
                            (
                                time.perf_counter()
                                - started
                            ) * 1000
                        )

                        print(
                            f"JOB {index:02d}: {status}",
                            flush=True,
                        )

                        return

                    await asyncio.sleep(0.25)

                raise TimeoutError(
                    f"Job {index} did not finish"
                )

        monitor_task = asyncio.create_task(monitor())
        started = time.perf_counter()

        try:
            await asyncio.gather(*[
                execute(index)
                for index in range(TOTAL_JOBS)
            ])

        finally:
            monitoring = False
            await monitor_task

        elapsed = time.perf_counter() - started

    report = {
        "submitted_jobs": TOTAL_JOBS,
        "unique_jobs": len(identifiers),
        "terminal_jobs": len(latencies),
        "processing_statuses": dict(statuses),
        "attribution_statuses": dict(
            attribution_statuses
        ),
        "client_concurrency": CLIENT_CONCURRENCY,
        "configured_worker_limit": 2,
        "observed_peak_running_jobs": peak_running,
        "duration_seconds": round(elapsed, 3),
        "jobs_per_second": round(
            len(latencies) / elapsed, 3
        ),
        "mean_job_latency_ms": round(
            statistics.mean(latencies), 3
        ),
        "median_job_latency_ms": round(
            statistics.median(latencies), 3
        ),
        "p95_job_latency_ms": round(
            percentile(latencies, 0.95), 3
        ),
        "maximum_job_latency_ms": round(
            max(latencies), 3
        ),
        "p95_post_latency_ms": round(
            percentile(post_latencies, 0.95), 3
        ),
        "p95_get_latency_ms": round(
            percentile(get_latencies, 0.95), 3
        ),
        "post_requests": len(post_latencies),
        "get_poll_requests": len(get_latencies),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "logical_cpus": os.cpu_count(),
    }

    report["passed"] = (
        len(identifiers) == TOTAL_JOBS
        and len(latencies) == TOTAL_JOBS
        and statuses["FAILED"] == 0
        and 1 <= peak_running <= 2
        and attribution_statuses["UNKNOWN"] == TOTAL_JOBS
    )

    return report


def main():
    with tempfile.TemporaryDirectory(
        prefix="uas-rest-benchmark-"
    ) as temporary:

        workspace = Path(temporary)
        database = workspace / "benchmark.db"
        port = available_port()
        api_key = secrets.token_hex(32)

        environment = os.environ.copy()

        from dotenv import dotenv_values

        for key, value in dotenv_values(
            ROOT / ".env"
        ).items():
            if value is not None:
                environment.setdefault(key, value)

        environment.update({
            "UAS_JOB_DATABASE_PATH": str(database),
            "UAS_API_KEY": api_key,
            "UAS_ALLOWED_HOSTS": "HOST-001",
            "PYTHONPATH": str(ROOT),
        })

        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PrivateFormat,
            PublicFormat,
            NoEncryption,
        )

        private_key = Ed25519PrivateKey.generate()

        private_path = workspace / "benchmark-private.pem"
        public_path = workspace / "benchmark-public.pem"

        private_path.write_bytes(
            private_key.private_bytes(
                Encoding.PEM,
                PrivateFormat.PKCS8,
                NoEncryption(),
            )
        )

        private_path.chmod(0o600)

        public_path.write_bytes(
            private_key.public_key().public_bytes(
                Encoding.PEM,
                PublicFormat.SubjectPublicKeyInfo,
            )
        )

        environment.update({
            "UAS_LINUX_COLLECTOR_PRIVATE_KEY":
                str(private_path),
            "UAS_LINUX_COLLECTOR_PUBLIC_KEY":
                str(public_path),
        })

        # Validate the actual settings before launching.
        subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "from app.config import settings; "
                    "from app.database.jobs import DATABASE_PATH; "
                    "from pathlib import Path; "
                    f"assert DATABASE_PATH == Path({str(database)!r}); "
                    "assert settings.linux_collector_private_key_path "
                    f".resolve() == Path({str(private_path)!r}); "
                    "assert settings.linux_collector_public_key_path "
                    f".resolve() == Path({str(public_path)!r}); "
                    "print('DATABASE AND KEY ISOLATION: PASSED')"
                ),
            ],
            cwd=workspace,
            env=environment,
            check=True,
        )

        log_path = workspace / "server.log"

        usage_before = resource.getrusage(
            resource.RUSAGE_CHILDREN
        )

        with log_path.open("w") as log:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "uvicorn",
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
                report = asyncio.run(
                    benchmark(
                        f"http://127.0.0.1:{port}",
                        api_key,
                        database,
                    )
                )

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

        usage_after = resource.getrusage(
            resource.RUSAGE_CHILDREN
        )

        report["child_cpu_seconds"] = round(
            usage_after.ru_utime
            + usage_after.ru_stime
            - usage_before.ru_utime
            - usage_before.ru_stime,
            3,
        )

        report["child_peak_rss_mib"] = round(
            usage_after.ru_maxrss / 1024, 3
        )

        report["scope"] = (
            "Actual loopback Uvicorn REST API, "
            "production worker and Linux evidence provider, "
            "synthetic requests, temporary database and keys. "
            "No verified file operations generated."
        )

        output = (
            ROOT / "docs" / "REST_API_BENCHMARK.json"
        )

        output.write_text(
            json.dumps(report, indent=2) + "\n"
        )

        print(json.dumps(report, indent=2))
        print("REPORT:", output)
        print("BENCHMARK:", "PASS" if report["passed"] else "FAIL")

        return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
