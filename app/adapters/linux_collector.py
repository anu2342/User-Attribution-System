import os
import re
import stat
import subprocess
from pathlib import Path

from dotenv import load_dotenv


class LinuxAuditCollector:
    """Collect Linux audit evidence and inspect its source security."""

    def __init__(self):
        self.integrity_findings = []

    @staticmethod
    def _check_audit_status():
        findings = []
        try:
            result = subprocess.run(
                ["sudo", "-n", os.getenv("UAS_LINUX_AUDITCTL_PATH", "/usr/sbin/auditctl"), "-s"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return ["Unable to inspect Linux audit subsystem status"]

        if result.returncode != 0:
            return ["Linux audit subsystem status could not be verified"]

        status = {}
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                status[parts[0]] = parts[1:]

        if status.get("enabled", [None])[0] != "1":
            findings.append("Linux audit subsystem is not enabled")
        if status.get("failure", [None])[0] != "1":
            findings.append("Linux audit failure mode is not set to 1")
        if status.get("lost", [None])[0] != "0":
            findings.append("Linux audit subsystem reports lost records")

        loginuid = status.get("loginuid_immutable", [])
        if len(loginuid) < 2 or loginuid[0] != "1" or loginuid[1] != "locked":
            findings.append("Linux login UID immutability is not locked")

        return findings

    @staticmethod
    def _check_log_permissions(files):
        findings = []
        for path in files:
            try:
                metadata = path.stat()
            except OSError:
                findings.append(f"Audit log metadata could not be inspected: {path}")
                continue

            if metadata.st_uid != 0:
                findings.append(f"Audit log is not owned by root: {path}")
            if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                findings.append(f"Audit log is writable by group or others: {path}")

        return findings

    @staticmethod
    def _check_forwarding():
        config_file = Path(os.getenv("UAS_LINUX_RSYSLOG_CONFIG", "/etc/rsyslog.d/10-remote.conf"))

        try:
            content = config_file.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return [
                f"Rsyslog forwarding configuration could not be inspected: {config_file}"
            ]

        required_settings = {
            "imfile input": r'module\s*\(\s*load\s*=\s*"imfile"',
            "local audit log source": rf'File\s*=\s*"{re.escape(os.getenv("UAS_LINUX_AUDIT_LOG", "/var/log/audit/audit.log"))}"',
            "omfwd forwarding action": r'type\s*=\s*"omfwd"',
            "central audit server": rf'target\s*=\s*"{re.escape(os.getenv("UAS_CENTRAL_AUDIT_HOST", "192.168.56.109"))}"',
            "TCP transport": r'protocol\s*=\s*"tcp"',
            "TLS transport": r'StreamDriver\s*=\s*"gtls"',
            "TLS encryption": r'StreamDriverMode\s*=\s*"1"',
            "certificate authentication": r'StreamDriverAuthMode\s*=\s*"x509/name"',
            "central certificate identity": rf'StreamDriverPermittedPeers\s*=\s*"{re.escape(os.getenv("UAS_CENTRAL_AUDIT_TLS_PEER", "uas-audit-server"))}"',
        }

        findings = []

        for description, pattern in required_settings.items():
            if not re.search(pattern, content, re.IGNORECASE):
                findings.append(
                    f"Rsyslog forwarding configuration missing: {description}"
                )

        return findings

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

        self.integrity_findings = (
            self._check_audit_status()
            + self._check_log_permissions(files)
            + self._check_forwarding()
        )

        if not files:
            self.integrity_findings.append(
                f"Linux audit log source is unavailable: {audit_log}"
            )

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
            try:
                value = float(event_id.split(":")[0])
            except (ValueError, IndexError):
                return None

            return value if value >= 0 else None

        watch_events = {
            event_id: lines
            for event_id, lines in events.items()
            if timestamp(event_id) is not None
            and keys_in(lines) & watch_keys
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
                if timestamp(event_id) is None:
                    continue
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
