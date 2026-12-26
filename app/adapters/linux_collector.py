import os
import re
from pathlib import Path

from dotenv import load_dotenv


class LinuxAuditCollector:
    """Collect file-watch and matching write syscall evidence."""

    def collect(self, max_events: int = 100):
        if not 1 <= max_events <= 1000:
            raise ValueError("max_events must be between 1 and 1000")

        root = Path(__file__).resolve().parents[2]
        load_dotenv(root / ".env", override=True)

        configured_keys = {
            item.strip()
            for item in os.getenv("UAS_LINUX_AUDIT_KEYS", "").split(",")
            if item.strip()
        }

        write_key = "uas_write_syscalls"
        watch_keys = configured_keys - {write_key}

        if not watch_keys:
            raise RuntimeError("No file-watch audit key configured")

        audit_log = Path(
            os.getenv("UAS_LINUX_AUDIT_LOG", "/var/log/audit/audit.log")
        )

        files = [
            p for p in [audit_log, *audit_log.parent.glob(audit_log.name + ".*")]
            if p.is_file()
        ]

        events = {}

        for path in files:
            with path.open("r", encoding="utf-8", errors="replace") as file:
                for line in file:
                    match = re.search(r"msg=audit\(([^)]+)\)", line)
                    if match:
                        events.setdefault(match.group(1), []).append(line.strip())

        def keys_in(lines):
            result = set()
            for line in lines:
                match = re.search(r'\bkey=(?:"([^"]+)"|(\S+))', line)
                if match:
                    result.add(match.group(1) or match.group(2))
            return result

        def pid_in(lines):
            for line in lines:
                if "type=SYSCALL" in line:
                    match = re.search(r"\bpid=(\d+)\b", line)
                    if match:
                        return match.group(1)
            return None

        def timestamp(event_id):
            return float(event_id.split(":")[0])

        watch_events = {
            event_id: lines
            for event_id, lines in events.items()
            if keys_in(lines) & watch_keys
            and any("type=PATH" in line for line in lines)
        }

        selected = sorted(watch_events, key=timestamp)[-max_events:]

        combined = {
            event_id: watch_events[event_id]
            for event_id in selected
        }

        pids = {
            pid
            for event_id in selected
            if (pid := pid_in(watch_events[event_id]))
        }

        if write_key in configured_keys and pids:
            watch_times = [timestamp(event_id) for event_id in selected]

            for event_id, lines in events.items():
                if write_key not in keys_in(lines):
                    continue
                if pid_in(lines) not in pids:
                    continue
                if any(abs(timestamp(event_id) - t) <= 300 for t in watch_times):
                    combined[event_id] = lines

        ordered = sorted(combined, key=timestamp)

        return [
            line
            for event_id in ordered
            for line in combined[event_id]
        ]
