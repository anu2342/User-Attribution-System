"""Validate real process crashes against an isolated job database."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHILD = """
import sys
import time
from pathlib import Path
from app.database import jobs

jobs.JOB_LEASE_SECONDS = 8

identifier = sys.argv[1]
gate = Path(sys.argv[2])

while not gate.exists():
    time.sleep(0.01)

token = jobs.claim_leased_job(identifier)

print(token or "REJECTED", flush=True)

if token:
    time.sleep(60)
"""


def main():
    report = {}

    with tempfile.TemporaryDirectory(
        prefix="uas-crash-validation-"
    ) as directory:

        workspace = Path(directory)
        database = workspace / "jobs.db"
        gate = workspace / "start"

        os.environ["UAS_JOB_DATABASE_PATH"] = str(database)
        sys.path.insert(0, str(ROOT))

        from app.database import jobs

        assert jobs.DATABASE_PATH == database
        jobs.initialize_database(database)

        for i in range(8):
            jobs.create_job(
                f"JOB-{i}",
                {
                    "host_id": "TEST-HOST",
                    "event_id": f"EVENT-{i}"
                },
                database
            )

        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT)

        processes = []
        winners = []

        try:
            for i in range(8):
                identifier = f"JOB-{i}"

                process = subprocess.Popen(
                    [
                        sys.executable, "-c", CHILD,
                        identifier, str(gate)
                    ],
                    cwd=workspace,
                    env=env,
                    stdout=subprocess.PIPE,
                    text=True
                )

                processes.append((identifier, process))

            gate.touch()

            for identifier, process in processes:
                token = process.stdout.readline().strip()

                if token and token != "REJECTED":
                    winners.append(
                        (identifier, process, token)
                    )

            assert len(winners) == 2, winners

            print("INDEPENDENT PROCESSES: 8")
            print("SUCCESSFUL CLAIMS: 2")
            print("REJECTED CLAIMS: 6")
            print("GLOBAL CONCURRENCY LIMIT: PASSED")

            report["global_concurrency_limit"] = "PASSED"

            for identifier, process, token in winners:
                os.kill(process.pid, signal.SIGKILL)
                process.wait(timeout=10)

                assert process.returncode == -signal.SIGKILL
                assert jobs.get_job(
                    identifier, database
                )["status"] == "RUNNING"

            print("ACTUAL SIGKILL CRASHES: 2")
            report["actual_process_crashes"] = 2

            with jobs.get_connection(database) as conn:
                expiry = conn.execute(
                    "SELECT MAX(lease_expires_at) "
                    "FROM attribution_jobs "
                    "WHERE status='RUNNING'"
                ).fetchone()[0]

            assert expiry > time.time()

            assert jobs.recover_expired_leases(database) == 0

            print("PREMATURE RECOVERY PREVENTION: PASSED")

            time.sleep(max(0, expiry - time.time()) + 0.2)

            assert jobs.recover_expired_leases(database) == 2

            print("NATURAL LEASE EXPIRY: PASSED")
            print("CRASHED JOB RECOVERY: PASSED")

            report["natural_lease_recovery"] = "PASSED"

            for identifier, process, old_token in winners:
                new_token = jobs.claim_leased_job(
                    identifier, database
                )

                assert new_token
                assert new_token != old_token

                assert not jobs.finish_leased_job(
                    identifier,
                    old_token,
                    "COMPLETED",
                    result={"stale": True},
                    db_path=database
                )

                assert jobs.finish_leased_job(
                    identifier,
                    new_token,
                    "PARTIAL",
                    result={"recovered": True},
                    db_path=database
                )

                with jobs.get_connection(database) as conn:
                    row = conn.execute(
                        "SELECT status, attempt_count, lease_token "
                        "FROM attribution_jobs "
                        "WHERE attribution_id=?",
                        (identifier,)
                    ).fetchone()

                assert tuple(row) == ("PARTIAL", 2, None)

            print("STALE RESULT REJECTION: PASSED")
            print("RECOVERY ATTEMPT COUNT: PASSED")

            report["stale_result_rejection"] = "PASSED"

            jobs.create_job(
                "RETRY-TEST",
                {"host_id": "TEST-HOST", "event_id": "RETRY"},
                database
            )

            jobs.JOB_LEASE_SECONDS = 0.2

            for attempt in range(3):
                assert jobs.claim_leased_job(
                    "RETRY-TEST", database
                )

                time.sleep(0.3)
                assert jobs.recover_expired_leases(database) == 1

            result = jobs.get_job("RETRY-TEST", database)

            assert result["status"] == "FAILED"
            assert not jobs.claim_leased_job(
                "RETRY-TEST", database
            )

            print("MAXIMUM RETRY ENFORCEMENT: PASSED")

            report["maximum_retry_enforcement"] = "PASSED"

            for identifier, _, _ in winners:
                result = jobs.get_job(identifier, database)

                assert result["status"] == "PARTIAL"
                assert result["result"] == {"recovered": True}

            print("PERSISTENT TERMINAL RESULTS: PASSED")

            report["terminal_result_persistence"] = "PASSED"

        finally:
            for _, process in processes:
                if process.poll() is None:
                    process.kill()

                process.wait(timeout=10)

                if process.stdout:
                    process.stdout.close()

    report["scope"] = (
        "Independent OS processes, actual SIGKILL, "
        "isolated SQLite database and shortened test leases. "
        "Database lease coordination validation only."
    )

    output = ROOT / "docs/PROCESS_CRASH_VALIDATION.json"
    output.write_text(json.dumps(report, indent=2) + "\n")

    print("PROCESS CRASH VALIDATION: PASSED")


if __name__ == "__main__":
    main()
