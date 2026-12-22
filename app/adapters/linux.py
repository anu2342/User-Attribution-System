
import hashlib
import re
import sys
from datetime import datetime, timezone
from typing import Callable, Optional

from app.evidence.provider import (
    NormalizedEvidenceRecord,
    ObjectIdentity
)


def parse_audit_fields(line: str) -> dict:
    """Extract key=value fields from a Linux audit log line."""

    fields = {}
    pattern = r'(\w+)=(".*?"|\S+)'

    for key, value in re.findall(pattern, line):
        fields[key] = value.strip('"')

    return fields


def parse_audit_timestamp(value: str) -> datetime:
    """Convert Linux audit timestamp into UTC datetime."""

    seconds = float(value.split(":")[0])

    return datetime.fromtimestamp(
        seconds,
        tz=timezone.utc
    )


class LinuxAuditAdapter:

    def __init__(
        self,
        host_id: str,
        boot_id: Optional[str] = None,
        collector_id: Optional[str] = None,
        collection_key_id: Optional[str] = None,
        uid_resolver: Optional[Callable[[str], Optional[str]]] = None,
    ):
        self.host_id = host_id
        self.boot_id = boot_id
        self.collector_id = collector_id
        self.collection_key_id = collection_key_id
        self.uid_resolver = uid_resolver

    def _resolve_username(self, uid: Optional[str]) -> Optional[str]:
        """Resolve a numeric Linux UID to a username."""

        if uid is None or uid == "4294967295":
            return None

        if self.uid_resolver is not None:
            try:
                return self.uid_resolver(uid)
            except (KeyError, ValueError, OSError):
                return None

        if not sys.platform.startswith("linux"):
            return None

        try:
            import pwd

            return pwd.getpwuid(int(uid)).pw_name

        except (ImportError, KeyError, ValueError, OSError):
            return None

    def normalize(
        self,
        lines: list[str]
    ) -> list[NormalizedEvidenceRecord]:

        events = {}
        raw_event_lines = {}

        for line in lines:

            if "type=" not in line:
                continue

            fields = parse_audit_fields(line)

            event_match = re.search(
                r'msg=audit\(([^)]+)\)',
                line
            )

            if not event_match:
                continue

            event_id = event_match.group(1)

            events.setdefault(event_id, []).append(fields)
            raw_event_lines.setdefault(event_id, []).append(line)

        results = []

        for event_id, records in events.items():

            syscall = None
            path_record = None

            for item in records:

                if item.get("type") == "SYSCALL":
                    syscall = item

                elif item.get("type") == "PATH":
                    path_record = item

            if not syscall or not path_record:
                continue

            if syscall.get("success") != "yes":
                continue

            timestamp = parse_audit_timestamp(event_id)

            raw_event_data = "\n".join(
                raw_event_lines[event_id]
            )

            digest = hashlib.sha256(
                raw_event_data.encode("utf-8")
            ).hexdigest()

            operation = None
            nametype = path_record.get("nametype")

            if nametype == "CREATE":
                operation = "CREATED"

            elif nametype == "DELETE":
                operation = "DELETED"

            elif nametype == "NORMAL":
                syscall_number = syscall.get("syscall")

                # open/openat alone does not prove modification.
                if syscall_number in ("257", "2"):
                    operation = None

            identity = (
                ObjectIdentity(
                    volume_id=path_record.get("dev"),
                    object_id=path_record.get("inode")
                )
                if path_record.get("dev") or path_record.get("inode")
                else None
            )

            effective_uid = syscall.get("euid")
            audit_uid = syscall.get("auid")

            valid_audit_uid = (
                None if audit_uid in (None, "4294967295")
                else audit_uid
            )

            record = NormalizedEvidenceRecord(
                evidence_id=f"LINUX-{event_id}",
                source="LINUX_AUDIT",
                native_record_id=event_id,
                timestamp=timestamp,
                host_id=self.host_id,
                boot_id=self.boot_id,
                digest=digest,
                provenance="Parsed Linux Audit log",

                collector_id=self.collector_id,
                collection_key_id=self.collection_key_id,

                raw_event_data=raw_event_data,

                file_path=path_record.get("name"),
                object_identity=identity,
                event_type=operation,
                operation_successful=True,

                principal_id=effective_uid,
                username=self._resolve_username(effective_uid),
                domain=None,
                account_type="UNKNOWN",

                login_principal_id=valid_audit_uid,
                login_username=self._resolve_username(valid_audit_uid),

                session_id=(
                    None if syscall.get("ses") in (None, "4294967295")
                    else syscall.get("ses")
                ),

                session_type="LINUX_AUDIT",
                coverage_gaps=[]
            )

            record.coverage_gaps.append(
                "Linux audit event authenticity and integrity have not been independently validated"
            )

            results.append(record)

        return results
