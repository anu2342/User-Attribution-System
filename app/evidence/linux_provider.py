import re
from collections import Counter

from app.adapters.linux import LinuxAuditAdapter
from app.adapters.linux_collector import LinuxAuditCollector
from app.adapters.central_linux_collector import CentralLinuxAuditCollector
from app.evidence.provider import EvidenceNotFoundError
from app.config import settings


class LinuxEvidenceProvider:

    def __init__(
        self,
        host_id: str,
        boot_id=None,
        max_events: int = 100,
        security_service=None,
    ):
        self.host_id = host_id
        self.security_service = security_service
        self.collector = LinuxAuditCollector()
        self.central_collector = CentralLinuxAuditCollector()

        self.adapter = LinuxAuditAdapter(
            host_id=host_id,
            boot_id=boot_id,
            collector_id=settings.linux_collector_id,
            collection_key_id=settings.linux_collection_key_id,
        )

        self.max_events = max_events
        self._records = None

    @staticmethod
    def _event_id(line):
        match = re.search(r"msg=audit\(([^)]+)\)", line)
        return match.group(1) if match else None

    @staticmethod
    def _record_type(line):
        match = re.search(r"(?:^|\s)type=([A-Z0-9_]+)", line)
        return match.group(1) if match else None

    @classmethod
    def _event_record_counts(cls, lines):
        return Counter(
            record_type
            for line in lines
            if (record_type := cls._record_type(line)) is not None
        )

    @classmethod
    def _event_record_signatures(cls, lines):
        core_fields = {
            "SYSCALL": (
                "arch", "syscall", "success", "exit", "ppid", "pid",
                "a0", "a1", "a2", "a3", "items",
                "auid", "uid", "gid", "euid", "suid", "fsuid",
                "egid", "sgid", "fsgid", "tty", "ses", "comm",
                "exe", "subj", "key",
            ),
            "PATH": (
                "item", "name", "inode", "dev", "mode", "ouid",
                "ogid", "rdev", "nametype",
            ),
            "CWD": ("cwd",),
            "PROCTITLE": ("proctitle",),
        }

        signatures = Counter()

        for line in lines:
            record_type = cls._record_type(line)
            if record_type is None:
                continue

            type_match = re.search(r"(?:^|\s)type=", line)
            payload = line[type_match.start():] if type_match else line

            values = []
            for field in core_fields.get(record_type, ()):
                match = re.search(
                    rf'(?:^|\s){re.escape(field)}=("((?:\\.|[^"])*)"|([^\s]+))',
                    payload,
                )
                if match:
                    value = match.group(2)
                    if value is None:
                        value = match.group(3)
                    values.append((field, value))

            signatures[(record_type, tuple(sorted(values)))] += 1

        return signatures

    def _collect_combined_events(self):
        local_lines = self.collector.collect(
            max_events=self.max_events
        )

        local_events = {}
        for line in local_lines:
            event_id = self._event_id(line)
            if event_id:
                local_events.setdefault(event_id, []).append(line)

        central_error = None
        central_lines = []

        if local_events:
            try:
                central_lines = self.central_collector.collect_for_event_ids(
                    list(local_events)
                )
            except (OSError, RuntimeError, ValueError) as exc:
                central_error = (
                    "Central audit evidence retrieval failed: "
                    + str(exc)[:200]
                )

        central_events = {}
        for line in central_lines:
            event_id = self._event_id(line)
            if event_id:
                central_events.setdefault(event_id, []).append(line)

        findings = list(
            getattr(self.collector, "integrity_findings", [])
        )

        if central_error:
            findings.append(central_error)
        else:
            for event_id, local_event_lines in local_events.items():
                central_event_lines = central_events.get(event_id, [])

                if not central_event_lines:
                    findings.append(
                        f"Central audit copy missing for event {event_id}"
                    )
                    continue

                local_counts = self._event_record_counts(local_event_lines)
                central_counts = self._event_record_counts(
                    central_event_lines
                )

                if local_counts != central_counts:
                    findings.append(
                        f"Central audit record-type mismatch for event {event_id}: "
                        f"local={dict(local_counts)}, "
                        f"central={dict(central_counts)}"
                    )
                elif (
                    self._event_record_signatures(local_event_lines)
                    != self._event_record_signatures(central_event_lines)
                ):
                    findings.append(
                        f"Central audit content mismatch for event {event_id}: "
                        "local and central core fields differ"
                    )

        # Local audit records remain the preferred normalization source.
        combined = [
            line
            for event_lines in local_events.values()
            for line in event_lines
        ]

        return combined, findings

    def _load_records(self):
        if self._records is None:
            raw_events, findings = self._collect_combined_events()
            records = self.adapter.normalize(raw_events)

            for record in records:
                if not hasattr(record, "coverage_gaps"):
                    record.coverage_gaps = []

                record.coverage_gaps.extend(findings)

                # Collector signatures do not independently establish
                # original OS audit event authenticity.
                record.integrity_verified = False

                if self.security_service is not None:
                    signed = self.security_service.sign_collector_manifest(
                        record
                    )

                    record.collector_manifest = signed.manifest
                    record.collector_signature = signed.signature
                    record.collector_algorithm = signed.algorithm

            self._records = records

        return self._records

    async def resolve(self, host_id, evidence_id):
        if host_id != self.host_id:
            raise EvidenceNotFoundError(evidence_id)

        for record in self._load_records():
            if record.evidence_id == evidence_id:
                return record

        raise EvidenceNotFoundError(evidence_id)

    async def query(
        self,
        host_id,
        time_window,
        object_identity=None,
        path=None,
    ):
        if host_id != self.host_id:
            return []

        start_time, end_time = time_window
        results = []

        for record in self._load_records():
            if not start_time <= record.timestamp <= end_time:
                continue

            if object_identity is not None:
                if record.object_identity != object_identity:
                    continue
            elif path is not None:
                if record.file_path != path:
                    continue

            results.append(record)

        return results
