import os
import subprocess
from pathlib import Path

from dotenv import load_dotenv


class CentralLinuxAuditCollector:
    """Retrieve bounded forwarded Linux audit records from the central server."""

    MAX_EVENTS = 1000
    LINES_PER_EVENT = 20
    MAX_REMOTE_LINES = MAX_EVENTS * LINES_PER_EVENT

    def __init__(self):
        self.integrity_findings = []

    def collect(self, max_events: int = 100) -> list[str]:
        if not 1 <= max_events <= self.MAX_EVENTS:
            raise ValueError("max_events must be between 1 and 1000")

        root = Path(__file__).resolve().parents[2]
        load_dotenv(root / ".env", override=True)

        if os.getenv("UAS_CENTRAL_AUDIT_ENABLED", "false").lower() != "true":
            return []

        required_settings = (
            "UAS_CENTRAL_AUDIT_HOST",
            "UAS_CENTRAL_AUDIT_USER",
            "UAS_CENTRAL_AUDIT_LOG",
            "UAS_CENTRAL_AUDIT_SSH_KEY",
        )
        missing = [
            name for name in required_settings
            if not os.getenv(name)
        ]
        if missing:
            raise RuntimeError(
                "Central audit configuration is incomplete: "
                + ", ".join(missing)
            )

        host = os.environ["UAS_CENTRAL_AUDIT_HOST"]
        user = os.environ["UAS_CENTRAL_AUDIT_USER"]
        remote_log = os.environ["UAS_CENTRAL_AUDIT_LOG"]
        key_file = os.environ["UAS_CENTRAL_AUDIT_SSH_KEY"]

        if not Path(key_file).is_file():
            raise RuntimeError("Central audit SSH private key is unavailable")

        line_limit = min(
            self.MAX_REMOTE_LINES,
            max_events * self.LINES_PER_EVENT,
        )

        remote_command = (
            f"tail -n {line_limit} -- {remote_log}"
        )

        command = [
            "ssh",
            "-i", key_file,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=5",
            f"{user}@{host}",
            remote_command,
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=30,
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
