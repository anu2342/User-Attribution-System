import hashlib
import re
import sys
from datetime import datetime, timezone
from typing import Callable, Optional

from app.evidence.provider import (
    NormalizedEvidenceRecord,
    ObjectIdentity,
)


def parse_audit_fields(line: str) -> dict:
    """Extract key=value fields from a Linux audit log line."""
    pattern = r'(\w+)=(".*?"|\S+)'
    return {
        key: value.strip('"')
        for key, value in re.findall(pattern, line)
    }


def parse_audit_timestamp(value: str) -> datetime:
    """Convert Linux audit timestamp into UTC datetime."""
    seconds = float(value.split(":")[0])
    return datetime.fromtimestamp(seconds, tz=timezone.utc)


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

    @staticmethod
    def _number(value: Optional[str]) -> Optional[int]:
        if value is None:
            return None
        try:
            return int(value, 0)
        except ValueError:
            try:
                return int(value)
            except ValueError:
                return None

    @staticmethod
    def _audit_arg_number(value: Optional[str]) -> Optional[int]:
        """Parse raw Linux audit syscall arguments, which are hexadecimal."""
        if value is None:
            return None
        try:
            return int(value, 16)
        except ValueError:
            return None

    @staticmethod
    def _has_close_on_exec(syscall: dict) -> bool:
        """Check whether O_CLOEXEC was requested."""
        number = syscall.get("syscall")
        flags_value = (
            syscall.get("a2") if number == "257"
            else syscall.get("a1")
        )

        if not flags_value:
            return False

        if "O_CLOEXEC" in flags_value:
            return True

        flags = LinuxAuditAdapter._audit_arg_number(flags_value)
        return flags is not None and bool(flags & 0x80000)

    @staticmethod
    def _is_writable_open(syscall: dict) -> bool:
        number = syscall.get("syscall")

        flags_value = (
            syscall.get("a2") if number == "257"
            else syscall.get("a1")
        )

        if not flags_value:
            return False

        if "O_WRONLY" in flags_value or "O_RDWR" in flags_value:
            return True

        flags = LinuxAuditAdapter._audit_arg_number(flags_value)
        return flags is not None and (flags & 3) in (1, 2)

    @staticmethod
    def _is_truncating_open(syscall: dict) -> bool:
        number = syscall.get("syscall")
        value = syscall.get("a2") if number == "257" else syscall.get("a1")

        if not value:
            return False

        if "O_TRUNC" in value:
            return True

        try:
            flags = int(value, 16)
        except ValueError:
            return False

        return bool(flags & 0o1000)

    def _make_record(
        self,
        event_id: str,
        raw_lines: list[str],
        syscall: dict,
        path_record: Optional[dict],
        operation: Optional[str],
        file_path: Optional[str] = None,
        device: Optional[str] = None,
        inode: Optional[str] = None,
        previous_path: Optional[str] = None,
    ) -> NormalizedEvidenceRecord:

        raw_event_data = "\n".join(raw_lines)
        digest = hashlib.sha256(
            raw_event_data.encode("utf-8")
        ).hexdigest()

        if path_record:
            file_path = file_path or path_record.get("name")
            device = device or path_record.get("dev")
            inode = inode or path_record.get("inode")

        identity = (
            ObjectIdentity(volume_id=device, object_id=inode)
            if device or inode else None
        )

        effective_uid = syscall.get("euid")
        audit_uid = syscall.get("auid")

        valid_audit_uid = (
            None if audit_uid in (None, "4294967295")
            else audit_uid
        )

        gaps = [
            "Linux audit event authenticity and integrity have not been independently validated"
        ]

        if operation == "MODIFIED":
            gaps.append(
                "Write attribution uses observed PID and file-descriptor correlation; "
                "descriptor inheritance, duplication, reuse, or missing events may "
                "cause incomplete correlation"
            )

        return NormalizedEvidenceRecord(
            evidence_id=f"LINUX-{event_id}",
            source="LINUX_AUDIT",
            native_record_id=event_id,
            timestamp=parse_audit_timestamp(event_id),
            host_id=self.host_id,
            boot_id=self.boot_id,
            digest=digest,
            provenance="Parsed Linux Audit log",
            collector_id=self.collector_id,
            collection_key_id=self.collection_key_id,
            raw_event_data=raw_event_data,
            process_id=syscall.get("pid"),
            process_name=syscall.get("comm"),
            file_path=file_path,
            previous_path=previous_path,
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
            coverage_gaps=gaps,
        )

    def normalize(
        self,
        lines: list[str],
    ) -> list[NormalizedEvidenceRecord]:

        events = {}

        for line in lines:
            if "type=" not in line:
                continue

            fields = parse_audit_fields(line)
            match = re.search(r"msg=audit\(([^)]+)\)", line)

            if not match:
                continue

            event_id = match.group(1)

            event = events.setdefault(
                event_id,
                {"records": [], "raw_lines": []},
            )
            event["records"].append(fields)
            event["raw_lines"].append(line)

        ordered_events = sorted(
            events.items(),
            key=lambda item: (
                float(item[0].split(":")[0]),
                int(item[0].rsplit(":", 1)[1]),
            ),
        )

        results = []
        open_files = {}

        # Maps each process to its file-descriptor table.
        fd_tables = {}

        def get_fd_table_id(process_id):
            return fd_tables.get(process_id, process_id)

        for event_id, event_data in ordered_events:
            records = event_data["records"]
            raw_lines = event_data["raw_lines"]

            syscall = next(
                (r for r in records if r.get("type") == "SYSCALL"),
                None,
            )

            if not syscall or syscall.get("success") != "yes":
                continue

            number = syscall.get("syscall")
            pid = syscall.get("pid")

            path_records = [
                r for r in records if r.get("type") == "PATH"
            ]

            path_record = next(
                (
                    r for r in path_records
                    if r.get("nametype") not in ("PARENT", "UNKNOWN")
                ),
                path_records[0] if path_records else None,
            )

            # Detect rename operations from paired PATH records.
            rename_syscalls = ("82", "264", "316")

            non_parent_paths = [
                r for r in path_records
                if r.get("nametype") not in ("PARENT", "UNKNOWN")
            ]
            delete_paths = [
                r for r in non_parent_paths
                if r.get("nametype") == "DELETE"
            ]
            create_paths = [
                r for r in non_parent_paths
                if r.get("nametype") == "CREATE"
            ]

            rename_pairs = [
                (deleted, created)
                for deleted in delete_paths
                for created in create_paths
                if (
                    deleted.get("inode")
                    and created.get("inode")
                    and deleted.get("inode") == created.get("inode")
                    and deleted.get("dev") == created.get("dev")
                )
            ]

            if (
                number in rename_syscalls
                and len(rename_pairs) == 1
            ):
                source_path, destination_path = rename_pairs[0]

                results.append(
                    self._make_record(
                        event_id,
                        raw_lines,
                        syscall,
                        destination_path,
                        "RENAMED",
                        previous_path=source_path.get("name"),
                    )
                )
            elif path_record:
                nametype = path_record.get("nametype")

                if nametype in ("CREATE", "DELETE"):
                    operation = (
                        "CREATED" if nametype == "CREATE"
                        else "DELETED"
                    )
                    results.append(
                        self._make_record(
                            event_id,
                            raw_lines,
                            syscall,
                            path_record,
                            operation,
                        )
                    )
                elif (
                    syscall.get("arch") == "c000003e"
                    and number in (
                        "90", "92", "94", "132",
                        "188", "189", "197", "198",
                        "235", "260", "268", "280",
                    )
                    and nametype == "NORMAL"
                    and path_record.get("name") not in (None, "", "(null)")
                ):
                    # Successful x86_64 path-based metadata operations.
                    results.append(
                        self._make_record(
                            event_id,
                            raw_lines,
                            syscall,
                            path_record,
                            "METADATA_CHANGED",
                        )
                    )

                elif number == "76":
                    # truncate(path, length) modifies the named file.
                    results.append(
                        self._make_record(
                            event_id,
                            raw_lines,
                            syscall,
                            path_record,
                            "MODIFIED",
                        )
                    )

            if not pid:
                continue

            # Process creation: model shared and copied FD tables.
            if number in ("56", "57", "58"):
                child_pid = self._number(syscall.get("exit"))
                child_pid = str(child_pid) if child_pid is not None else None
                flags = (
                    self._audit_arg_number(syscall.get("a0"))
                    if number == "56" else 0
                )

                if child_pid and child_pid != "0":
                    parent_table = get_fd_table_id(pid)

                    if number == "56" and flags is not None and flags & 0x400:
                        # CLONE_FILES: explicitly register both owners.
                        fd_tables[pid] = parent_table
                        fd_tables[child_pid] = parent_table
                    else:
                        # fork, vfork, or clone without CLONE_FILES:
                        # child receives a separate copy.
                        child_table = child_pid
                        inherited_files = [
                            (fd, opened_file)
                            for (table_id, fd), opened_file in open_files.items()
                            if table_id == parent_table
                        ]

                        for fd, opened_file in inherited_files:
                            child_file = opened_file.copy()
                            child_file["raw_lines"] = (
                                opened_file["raw_lines"] + raw_lines
                            )
                            open_files[(child_table, fd)] = child_file

            # x86_64 close_range.
            elif number == "436":
                first_fd = self._audit_arg_number(syscall.get("a0"))
                last_fd = self._audit_arg_number(syscall.get("a1"))
                flags = self._audit_arg_number(syscall.get("a2")) or 0

                if first_fd is not None and last_fd is not None and last_fd >= first_fd:
                    table_id = get_fd_table_id(pid)

                    # CLOSE_RANGE_UNSHARE: create a private FD-table copy first.
                    if flags & 2:
                        new_table = f"{pid}:{event_id}"
                        copied_files = [
                            (fd, opened_file.copy())
                            for (owner_table, fd), opened_file in open_files.items()
                            if owner_table == table_id
                        ]

                        for fd, opened_file in copied_files:
                            open_files[(new_table, fd)] = opened_file

                        fd_tables[pid] = new_table
                        table_id = new_table

                    # CLOSE_RANGE_CLOEXEC marks descriptors for exec cleanup.
                    for key in list(open_files):
                        owner_table, fd = key
                        if owner_table == table_id and first_fd <= fd <= last_fd:
                            if flags & 4:
                                open_files[key]["close_on_exec"] = True
                            else:
                                open_files.pop(key, None)

            # execve / execveat: unshare FD table and close CLOEXEC descriptors.
            elif number in ("59", "322"):
                current_table = get_fd_table_id(pid)
                exec_table = f"{pid}:exec:{event_id}"

                copied_files = [
                    (fd, opened_file.copy())
                    for (owner_table, fd), opened_file in open_files.items()
                    if owner_table == current_table
                ]

                for fd, opened_file in copied_files:
                    open_files[(exec_table, fd)] = opened_file

                fd_tables[pid] = exec_table

                for key in list(open_files):
                    owner_table, fd = key
                    if (
                        owner_table == exec_table
                        and open_files[key].get("close_on_exec", False)
                    ):
                        open_files.pop(key, None)

            # x86_64 open, openat, and creat.
            if number in ("2", "257", "85"):
                if not path_record:
                    continue

                # creat() always opens the created file for writing.
                if number != "85" and not self._is_writable_open(syscall):
                    continue

                fd = self._number(syscall.get("exit"))

                if fd is None or fd < 0:
                    continue

                open_files[(get_fd_table_id(pid), fd)] = {
                    "file_path": path_record.get("name"),
                    "device": path_record.get("dev"),
                    "inode": path_record.get("inode"),
                    "raw_lines": raw_lines.copy(),
                    "close_on_exec": self._has_close_on_exec(syscall),
                }

                if (
                    (
                        number == "85"
                        or self._is_truncating_open(syscall)
                    )
                    and path_record.get("nametype") != "CREATE"
                ):
                    results.append(
                        self._make_record(
                            event_id,
                            raw_lines,
                            syscall,
                            path_record,
                            "MODIFIED",
                        )
                    )

            # x86_64 dup2 and dup3: duplicate a tracked file descriptor.
            elif number in ("33", "292"):
                source_fd = self._audit_arg_number(syscall.get("a0"))
                target_fd = self._audit_arg_number(syscall.get("a1"))

                if source_fd is None or target_fd is None:
                    continue

                if source_fd == target_fd:
                    continue

                table_id = get_fd_table_id(pid)
                source_file = open_files.get((table_id, source_fd))
                open_files.pop((table_id, target_fd), None)

                if source_file:
                    duplicated_file = source_file.copy()
                    duplicated_file["raw_lines"] = (
                        source_file["raw_lines"] + raw_lines
                    )

                    if number == "33":
                        duplicated_file["close_on_exec"] = False
                    else:
                        flags = self._audit_arg_number(syscall.get("a2"))
                        duplicated_file["close_on_exec"] = (
                            flags is not None and bool(flags & 0x80000)
                        )

                    open_files[(table_id, target_fd)] = duplicated_file

            # x86_64 fcntl: F_DUPFD, F_DUPFD_CLOEXEC, and F_SETFD.
            elif number == "72":
                fd = self._audit_arg_number(syscall.get("a0"))
                command = self._audit_arg_number(syscall.get("a1"))

                if fd is None or command is None:
                    continue

                table_id = get_fd_table_id(pid)

                # F_GETFD: read descriptor flags without changing state.
                if command == 1:
                    continue

                # F_SETFD: update FD_CLOEXEC on an existing descriptor.
                if command == 2:
                    descriptor = open_files.get((table_id, fd))
                    flags = self._audit_arg_number(syscall.get("a2"))

                    if descriptor is not None and flags is not None:
                        descriptor = descriptor.copy()
                        descriptor["raw_lines"] = (
                            descriptor["raw_lines"] + raw_lines
                        )
                        descriptor["close_on_exec"] = bool(flags & 0x1)
                        open_files[(table_id, fd)] = descriptor

                    continue

                # F_DUPFD and F_DUPFD_CLOEXEC.
                if command not in (0, 1030):
                    continue

                new_fd = self._number(syscall.get("exit"))

                if new_fd is None or new_fd < 0:
                    continue

                source_file = open_files.get((table_id, fd))

                if source_file:
                    duplicated_file = source_file.copy()
                    duplicated_file["raw_lines"] = (
                        source_file["raw_lines"] + raw_lines
                    )
                    duplicated_file["close_on_exec"] = command == 1030
                    open_files[(table_id, new_fd)] = duplicated_file

            # x86_64 ftruncate: modify a file through a tracked descriptor.
            elif (
                syscall.get("arch") == "c000003e"
                and number in ("91", "93", "190", "199")
            ):
                fd = self._audit_arg_number(syscall.get("a0"))
                opened_file = open_files.get(
                    (get_fd_table_id(pid), fd)
                )

                if not opened_file or not opened_file["file_path"]:
                    continue

                results.append(
                    self._make_record(
                        event_id,
                        opened_file["raw_lines"] + raw_lines,
                        syscall,
                        None,
                        "METADATA_CHANGED",
                        file_path=opened_file["file_path"],
                        device=opened_file["device"],
                        inode=opened_file["inode"],
                    )
                )

            elif number in ("77", "285"):
                fd = self._audit_arg_number(syscall.get("a0"))

                if fd is None:
                    continue

                opened_file = open_files.get((get_fd_table_id(pid), fd))

                if not opened_file or not opened_file["file_path"]:
                    continue

                results.append(
                    self._make_record(
                        event_id,
                        opened_file["raw_lines"] + raw_lines,
                        syscall,
                        None,
                        "MODIFIED",
                        file_path=opened_file["file_path"],
                        device=opened_file["device"],
                        inode=opened_file["inode"],
                    )
                )

            # x86_64 write, pwrite64, writev, pwritev, and pwritev2.
            elif number in ("1", "18", "20", "296", "328"):
                fd = self._audit_arg_number(syscall.get("a0"))
                bytes_written = self._number(syscall.get("exit"))

                if fd is None or bytes_written is None or bytes_written <= 0:
                    continue

                opened_file = open_files.get((get_fd_table_id(pid), fd))

                if not opened_file or not opened_file["file_path"]:
                    continue

                combined_raw_lines = (
                    opened_file["raw_lines"] + raw_lines
                )

                results.append(
                    self._make_record(
                        event_id,
                        combined_raw_lines,
                        syscall,
                        None,
                        "MODIFIED",
                        file_path=opened_file["file_path"],
                        device=opened_file["device"],
                        inode=opened_file["inode"],
                    )
                )

            # x86_64 close: stop tracking this descriptor.
            elif number == "3":
                fd = self._audit_arg_number(syscall.get("a0"))

                if fd is not None:
                    open_files.pop((get_fd_table_id(pid), fd), None)

            # exit and exit_group: release the terminating process FD table.
            elif number in ("60", "231"):
                table_id = get_fd_table_id(pid)

                # Remove only this process's table association.
                fd_tables.pop(pid, None)

                # A CLONE_FILES sibling may still own the shared table.
                table_still_shared = (
                    table_id in fd_tables.values()
                )

                if not table_still_shared:
                    for key in list(open_files):
                        if key[0] == table_id:
                            open_files.pop(key, None)

        return results
