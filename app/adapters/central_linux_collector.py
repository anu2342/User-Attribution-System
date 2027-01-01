import os
import re
import shlex
import subprocess
from pathlib import Path

from dotenv import load_dotenv


class CentralLinuxAuditCollector:
    """Retrieve bounded forwarded Linux audit records from the central server."""

    MAX_EVENTS = 1000
    LINES_PER_EVENT = 20
    MAX_REMOTE_LINES = MAX_EVENTS * LINES_PER_EVENT

    EVENT_ID_PATTERN = re.compile(r"^\d+(?:\.\d+)?:\d+$")

    REMOTE_EVENT_SEARCH = r'''
import sys
from datetime import datetime

path = sys.argv[1]
event_ids = sys.argv[2:]
WINDOW_SECONDS = 5

def line_timestamp(line):
    try:
        value = line[:25].decode("ascii")
        return datetime.fromisoformat(value).timestamp()
    except (ValueError, UnicodeError, OverflowError):
        return None

def find_offset(file_obj, target):
    file_obj.seek(0, 2)
    lo, hi = 0, file_obj.tell()

    while lo < hi:
        mid = (lo + hi) // 2
        file_obj.seek(mid)

        if mid:
            file_obj.readline()

        pos = file_obj.tell()
        line = file_obj.readline()

        if not line:
            hi = mid
            continue

        timestamp = line_timestamp(line)

        if timestamp is None:
            lo = file_obj.tell()
        elif timestamp < target:
            lo = file_obj.tell()
        else:
            hi = mid

    return lo

with open(path, "rb") as source:
    for event_id in event_ids:
        try:
            timestamp_text, serial = event_id.rsplit(":", 1)
            target = float(timestamp_text)
        except ValueError:
            continue

        start = find_offset(source, target - WINDOW_SECONDS)
        source.seek(start)

        while True:
            line = source.readline()
            if not line:
                break

            timestamp = line_timestamp(line)

            if timestamp is not None and timestamp > target + WINDOW_SECONDS:
                break

            if b"msg=audit(" + event_id.encode("ascii") + b")" in line:
                sys.stdout.buffer.write(line)
'''

    def __init__(self):
        self.integrity_findings = []

    def _configuration(self):
        root = Path(__file__).resolve().parents[2]
        load_dotenv(root / ".env", override=True)

        if os.getenv("UAS_CENTRAL_AUDIT_ENABLED", "false").lower() != "true":
            return None

        required = (
            "UAS_CENTRAL_AUDIT_HOST",
            "UAS_CENTRAL_AUDIT_USER",
            "UAS_CENTRAL_AUDIT_LOG",
            "UAS_CENTRAL_AUDIT_SSH_KEY",
        )

        missing = [name for name in required if not os.getenv(name)]
        if missing:
            raise RuntimeError(
                "Central audit configuration is incomplete: "
                + ", ".join(missing)
            )

        key_file = os.environ["UAS_CENTRAL_AUDIT_SSH_KEY"]

        if not Path(key_file).is_file():
            raise RuntimeError("Central audit SSH private key is unavailable")

        return (
            os.environ["UAS_CENTRAL_AUDIT_HOST"],
            os.environ["UAS_CENTRAL_AUDIT_USER"],
            os.environ["UAS_CENTRAL_AUDIT_LOG"],
            key_file,
        )

    @staticmethod
    def _ssh_command(host, user, key_file, remote_command):
        return [
            "ssh",
            "-i", key_file,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=5",
            f"{user}@{host}",
            remote_command,
        ]

    @staticmethod
    def _run(command, timeout):
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(
                "Central audit log retrieval failed"
            ) from exc

        if result.returncode != 0:
            raise RuntimeError(
                "Central audit log retrieval failed: "
                + result.stderr.strip()[:300]
            )

        return result

    def collect_for_event_ids(self, event_ids: list[str]) -> list[str]:
        """Retrieve complete central copies of specific audit event IDs."""
        if not event_ids:
            return []

        if len(event_ids) > self.MAX_EVENTS:
            raise ValueError("event_ids cannot contain more than 1000 items")

        unique_ids = list(dict.fromkeys(event_ids))

        if any(
            not isinstance(event_id, str)
            or not self.EVENT_ID_PATTERN.fullmatch(event_id)
            for event_id in unique_ids
        ):
            raise ValueError("event_ids contains an invalid audit event ID")

        config = self._configuration()
        if config is None:
            return []

        host, user, remote_log, key_file = config

        remote_args = [
            "python3",
            "-c",
            self.REMOTE_EVENT_SEARCH,
            remote_log,
            *unique_ids,
        ]
        remote_command = shlex.join(remote_args)

        command = self._ssh_command(
            host, user, key_file, remote_command
        )

        result = self._run(command, timeout=60)

        return [
            line.replace("#035", " ")
            for line in result.stdout.splitlines()
            if "msg=audit(" in line and "type=" in line
        ]

    def collect(self, max_events: int = 100) -> list[str]:
        if not 1 <= max_events <= self.MAX_EVENTS:
            raise ValueError("max_events must be between 1 and 1000")

        config = self._configuration()
        if config is None:
            return []

        host, user, remote_log, key_file = config

        line_limit = min(
            self.MAX_REMOTE_LINES,
            max_events * self.LINES_PER_EVENT,
        )

        remote_command = shlex.join([
            "tail", "-n", str(line_limit), "--", remote_log
        ])

        command = self._ssh_command(
            host, user, key_file, remote_command
        )

        result = self._run(command, timeout=30)

        events = {}

        for line in result.stdout.splitlines():
            if "msg=audit(" not in line or "type=" not in line:
                continue

            start = line.find("msg=audit(")
            event_id = (
                line[start + len("msg=audit("):]
                .split(")", 1)[0]
            )

            if ":" not in event_id:
                continue

            events.setdefault(event_id, []).append(line.strip())

        def event_sort_key(item):
            event_id = item[0]
            try:
                timestamp, serial = event_id.rsplit(":", 1)
                return float(timestamp), int(serial)
            except (ValueError, TypeError):
                return 0.0, 0

        ordered = sorted(events.items(), key=event_sort_key)
        selected = ordered[-max_events:]

        return [
            line.replace("#035", " ")
            for _, event_lines in selected
            for line in event_lines
        ]
