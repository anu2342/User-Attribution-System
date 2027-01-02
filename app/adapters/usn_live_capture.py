import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from app.adapters.usn_collector import collect_signed_usn

ROOT = Path(r"C:\ProgramData\UAS-USN-Collector")
MAX_CAPTURE_BYTES = 64 * 1024 * 1024
CAPTURE_TIMEOUT = 120


def run_windows_command(arguments):
    result = subprocess.run(
        arguments,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return result.stdout


def query_identity():
    volume_output = run_windows_command(
        ["mountvol", "C:\\", "/L"]
    )

    volume = re.search(
        r"Volume\{([0-9a-fA-F-]{36})\}",
        volume_output,
    )

    journal_output = run_windows_command(
        ["fsutil", "usn", "queryjournal", "C:"]
    )

    journal = re.search(
        r"Usn Journal ID\s*:\s*(0x[0-9a-fA-F]+)",
        journal_output,
    )

    first = re.search(
        r"First Usn\s*:\s*(0x[0-9a-fA-F]+)",
        journal_output,
    )

    next_usn = re.search(
        r"Next Usn\s*:\s*(0x[0-9a-fA-F]+)",
        journal_output,
    )

    if not all((volume, journal, first, next_usn)):
        raise RuntimeError("Unable to establish NTFS journal identity")

    return {
        "volume_id": volume.group(1).lower(),
        "journal_id": f"0x{int(journal.group(1), 16):016x}",
        "first_usn": int(first.group(1), 16),
        "next_usn": int(next_usn.group(1), 16),
    }


def capture_and_sign(start_usn, output_path=None):
    if os.name != "nt":
        raise RuntimeError("Live USN capture requires Windows")

    if not isinstance(start_usn, int) or start_usn < 0:
        raise ValueError("Invalid starting USN")

    before = query_identity()

    if not before["first_usn"] <= start_usn < before["next_usn"]:
        raise ValueError("Starting USN outside retained journal")

    if before["next_usn"] - start_usn > MAX_CAPTURE_BYTES:
        raise ValueError("Requested journal range exceeds capture limit")

    evidence_dir = ROOT / "evidence"

    if not evidence_dir.is_dir():
        raise RuntimeError("Protected evidence directory missing")

    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".csv",
            dir=evidence_dir,
            delete=False,
        ) as output:
            temporary = Path(output.name)

            process = subprocess.Popen(
                [
                    "fsutil", "usn", "readjournal",
                    "C:", "csv", f"startusn={start_usn}",
                ],
                stdout=output,
                stderr=subprocess.DEVNULL,
            )

            deadline = time.monotonic() + CAPTURE_TIMEOUT

            try:
                while process.poll() is None:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("USN capture timed out")

                    if temporary.stat().st_size > MAX_CAPTURE_BYTES:
                        raise RuntimeError("USN capture exceeds size limit")

                    time.sleep(0.05)

                if process.returncode != 0:
                    raise RuntimeError(
                        f"USN capture failed: {process.returncode}"
                    )

            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

        if temporary.stat().st_size > MAX_CAPTURE_BYTES:
            raise RuntimeError("USN capture exceeds size limit")

        after = query_identity()

        if (
            before["volume_id"] != after["volume_id"]
            or before["journal_id"] != after["journal_id"]
        ):
            raise RuntimeError("Journal identity changed during capture")

        if after["first_usn"] > start_usn:
            raise RuntimeError("Journal retention changed during capture")

        output_options = {}

        if output_path is not None:
            output_options["output_path"] = str(output_path)

        count = collect_signed_usn(
            **output_options,
            csv_path=str(temporary),
            target_filename=None,
            volume_id=before["volume_id"],
            journal_id=before["journal_id"],
            start_usn=start_usn,
            end_usn=after["next_usn"],
        )

        return {
            "volume_id": before["volume_id"],
            "journal_id": before["journal_id"],
            "start_usn": start_usn,
            "observed_next_usn": after["next_usn"],
            "signed_records": count,
        }

    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--start-usn",
        required=True,
        type=lambda value: int(value, 0),
    )

    args = parser.parse_args()

    print(json.dumps(
        capture_and_sign(args.start_usn),
        indent=2,
    ))
