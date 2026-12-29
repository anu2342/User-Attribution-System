import os
import subprocess
from pathlib import Path

from dotenv import load_dotenv


class CentralLinuxAuditCollector:
    """Retrieve forwarded Linux audit records from the central audit server."""

    def __init__(self):
        self.integrity_findings = []

    def collect(self, max_events: int = 100) -> list[str]:
        if not 1 <= max_events <= 1000:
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

        command = [
            "ssh",
            "-i", key_file,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=5",
            f"{user}@{host}",
            "cat", remote_log,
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

        lines = [
            line.strip()
            for line in result.stdout.splitlines()
            if "msg=audit(" in line and "type=" in line
        ]

        events = {}
        for line in lines:
            start = line.find("msg=audit(")
            event_id = line[start + len("msg=audit("):].split(")", 1)[0]
            events.setdefault(event_id, []).append(line)

        ordered = sorted(
            events.items(),
            key=lambda item: (
                float(item[0].split(":")[0]),
                int(item[0].rsplit(":", 1)[1]),
            ),
        )

        selected = ordered[-max_events:]

        return [
            line.replace("#035", " ")
            for _, event_lines in selected
            for line in event_lines
        ]
