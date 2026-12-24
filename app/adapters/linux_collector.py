import os
import re
import subprocess

from dotenv import load_dotenv


class LinuxAuditCollector:
    """Collect complete Linux audit event groups using ausearch."""

    def collect(self, max_events: int = 100):
        if not 1 <= max_events <= 1000:
            raise ValueError("max_events must be between 1 and 1000")

        load_dotenv()

        configured_keys = [
            key.strip()
            for key in os.getenv("UAS_LINUX_AUDIT_KEYS", "").split(",")
            if key.strip()
        ]

        watch_keys = [
            key for key in configured_keys
            if key != "uas_write_syscalls"
        ]

        if not watch_keys:
            raise RuntimeError(
                "No file-watch audit key configured in UAS_LINUX_AUDIT_KEYS"
            )

        try:
            result = subprocess.run(
                [
                    "ausearch",
                    "--raw",
                    "-k",
                    watch_keys[0],
                    "--start",
                    "recent",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                "ausearch is not installed or not available in PATH"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Linux audit collection timed out") from exc

        if result.returncode not in (0, 1):
            raise RuntimeError(
                f"ausearch failed: {result.stderr.strip()}"
            )

        events = {}
        event_order = []

        for line in result.stdout.splitlines():
            if "type=" not in line:
                continue

            match = re.search(r"msg=audit\(([^)]+)\)", line)
            if not match:
                continue

            event_id = match.group(1)

            if event_id not in events:
                events[event_id] = []
                event_order.append(event_id)

            events[event_id].append(line.strip())

        selected_events = [
            event_id
            for event_id in event_order
            if any(
                "type=PATH" in line
                for line in events[event_id]
            )
        ][-max_events:]

        return [
            line
            for event_id in selected_events
            for line in events[event_id]
        ]
