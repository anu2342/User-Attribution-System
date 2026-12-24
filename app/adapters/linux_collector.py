import os
import re
import subprocess

from dotenv import load_dotenv


class LinuxAuditCollector:
    """Collect file-watch events and matching write syscall evidence."""

    def collect(self, max_events: int = 100):
        if not 1 <= max_events <= 1000:
            raise ValueError("max_events must be between 1 and 1000")

        load_dotenv()

        configured_keys = [
            key.strip()
            for key in os.getenv("UAS_LINUX_AUDIT_KEYS", "").split(",")
            if key.strip()
        ]

        write_key = "uas_write_syscalls"
        watch_keys = [
            key for key in configured_keys
            if key != write_key
        ]

        if not watch_keys:
            raise RuntimeError(
                "No file-watch audit key configured in UAS_LINUX_AUDIT_KEYS"
            )

        def run_ausearch(args):
            try:
                result = subprocess.run(
                    ["ausearch", "--raw", *args],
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
                raise RuntimeError(
                    "Linux audit collection timed out"
                ) from exc

            if result.returncode not in (0, 1):
                raise RuntimeError(
                    f"ausearch failed: {result.stderr.strip()}"
                )

            return result.stdout.splitlines()

        def group_events(lines):
            events = {}
            order = []

            for line in lines:
                if "type=" not in line:
                    continue

                match = re.search(r"msg=audit\(([^)]+)\)", line)
                if not match:
                    continue

                event_id = match.group(1)

                if event_id not in events:
                    events[event_id] = []
                    order.append(event_id)

                events[event_id].append(line.strip())

            return events, order

        # Collect file-watch events.
        watch_lines = []

        for key in watch_keys:
            watch_lines.extend(
                run_ausearch(["-k", key, "--start", "recent"])
            )

        watch_events, watch_order = group_events(watch_lines)

        selected_watch = [
            event_id
            for event_id in watch_order
            if any(
                "type=PATH" in line
                for line in watch_events[event_id]
            )
        ][-max_events:]

        if not selected_watch:
            return []

        # Identify processes responsible for file-watch events.
        selected_pids = set()

        for event_id in selected_watch:
            for line in watch_events[event_id]:
                if "type=SYSCALL" not in line:
                    continue

                match = re.search(r"\bpid=(\d+)\b", line)

                if match:
                    selected_pids.add(match.group(1))

        combined_events = {
            event_id: watch_events[event_id]
            for event_id in selected_watch
        }

        # Search write events only once, then filter by PID.
        if write_key in configured_keys and selected_pids:
            write_lines = run_ausearch([
                "-k", write_key,
                "--start", "recent",
            ])

            write_events, write_order = group_events(write_lines)

            for event_id in write_order:
                event_lines = write_events[event_id]

                matching_pid = any(
                    "type=SYSCALL" in line
                    and (
                        match := re.search(r"\bpid=(\d+)\b", line)
                    )
                    and match.group(1) in selected_pids
                    for line in event_lines
                )

                if matching_pid:
                    combined_events[event_id] = event_lines

        # Sort complete audit event groups chronologically.
        combined_order = sorted(
            combined_events,
            key=lambda event_id: (
                float(event_id.split(":")[0]),
                int(event_id.split(":")[-1]),
            ),
        )

        return [
            line
            for event_id in combined_order
            for line in combined_events[event_id]
        ]
