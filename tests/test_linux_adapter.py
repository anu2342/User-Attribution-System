
from pathlib import Path
import pwd

from app.adapters.linux import (
    LinuxAuditAdapter,
    parse_audit_fields
)


def test_parse_audit_fields():

    line = 'type=SYSCALL success=yes auid=1000 comm="touch"'

    fields = parse_audit_fields(line)

    assert fields["success"] == "yes"
    assert fields["auid"] == "1000"
    assert fields["comm"] == "touch"


def test_normalize_linux_audit():

    log_path = Path("tests/fixtures/linux_audit_sample.log")

    lines = log_path.read_text(encoding="utf-8").splitlines()

    adapter = LinuxAuditAdapter(
        host_id="HOST-001",
        boot_id="BOOT-001"
    )

    results = adapter.normalize(lines)

    assert len(results) == 1

    record = results[0]

    assert record.host_id == "HOST-001"
    assert record.file_path == "/var/log/example.txt"
    assert record.event_type == "CREATED"
    assert record.operation_successful is True
    assert record.principal_id == "1000"
    assert record.login_principal_id == "1000"
    assert record.session_id == "10"


def test_unsuccessful_syscall_is_ignored():

    lines = [
        'type=SYSCALL msg=audit(1797422400.123:1001): success=no auid=1000 euid=1000',
        'type=PATH msg=audit(1797422400.123:1001): name="/tmp/test.txt" inode=200 dev=08:01 nametype=CREATE'
    ]

    adapter = LinuxAuditAdapter("HOST-001")

    results = adapter.normalize(lines)

    assert results == []


def test_missing_login_user_is_unknown():

    lines = [
        'type=SYSCALL msg=audit(1797422400.123:1002): success=yes auid=4294967295 euid=0 ses=4294967295',
        'type=PATH msg=audit(1797422400.123:1002): name="/tmp/test.txt" inode=200 dev=08:01 nametype=CREATE'
    ]

    adapter = LinuxAuditAdapter("HOST-001")

    results = adapter.normalize(lines)

    assert len(results) == 1
    assert results[0].login_principal_id is None
    assert results[0].session_id is None
def test_linux_uid_username_resolution():

    lines = [
        'type=SYSCALL msg=audit(1797422400.123:1003): success=yes auid=1000 euid=1001 ses=10',
        'type=PATH msg=audit(1797422400.123:1003): name="/tmp/test.txt" inode=200 dev=08:01 nametype=CREATE'
    ]

    adapter = LinuxAuditAdapter(
        "HOST-001",
        uid_resolver=lambda uid: {
            "1000": "loginuser",
            "1001": "effectiveuser"
        }.get(uid)
    )

    results = adapter.normalize(lines)

    assert len(results) == 1
    assert results[0].username == "effectiveuser"
    assert results[0].login_username == "loginuser"


def test_linux_unknown_uid_returns_none():

    lines = [
        'type=SYSCALL msg=audit(1797422400.123:1004): success=yes auid=9999 euid=9998 ses=10',
        'type=PATH msg=audit(1797422400.123:1004): name="/tmp/test.txt" inode=200 dev=08:01 nametype=CREATE'
    ]

    adapter = LinuxAuditAdapter(
        "HOST-001",
        uid_resolver=lambda uid: None
    )

    results = adapter.normalize(lines)

    assert len(results) == 1
    assert results[0].username is None
    assert results[0].login_username is None


def test_normalize_linux_file_modification():

    log_path = Path("tests/fixtures/linux_audit_write_sample.log")

    lines = log_path.read_text(encoding="utf-8").splitlines()

    adapter = LinuxAuditAdapter(
        host_id="HOST-001",
        boot_id="BOOT-001"
    )

    results = adapter.normalize(lines)

    modified = [
        record for record in results
        if record.event_type == "MODIFIED"
    ]

    assert len(modified) == 1

    record = modified[0]

    assert record.file_path == "/tmp/test.txt"
    assert record.object_identity.object_id == "300"
    assert record.object_identity.volume_id == "08:01"
    assert record.process_id == "5000"
    assert record.process_name == "python"
    assert record.operation_successful is True
    assert record.username == pwd.getpwuid(1000).pw_name
    assert len(record.raw_event_data.splitlines()) == 3
    assert "syscall=257" in record.raw_event_data
    assert "syscall=1" in record.raw_event_data


def test_new_file_with_create_and_truncate_flags_is_only_created():
    lines = [
        'type=SYSCALL msg=audit(1797422402.123:1005): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_CREAT|O_TRUNC auid=1000 uid=1000 euid=1000 ses=10 pid=5001 comm="python"',
        'type=PATH msg=audit(1797422402.123:1005): item=0 name="/tmp/new.txt" inode=301 dev=08:01 nametype=CREATE',
    ]

    adapter = LinuxAuditAdapter("HOST-001")
    results = adapter.normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "CREATED"
    assert results[0].file_path == "/tmp/new.txt"


def test_numeric_linux_open_flags_detect_append_and_truncate():
    append_flags = {
        "syscall": "257",
        "a2": "0x401",  # O_WRONLY | O_APPEND
    }
    truncate_flags = {
        "syscall": "257",
        "a2": "0x201",  # O_WRONLY | O_TRUNC
    }

    assert LinuxAuditAdapter._is_writable_open(append_flags) is True
    assert LinuxAuditAdapter._is_truncating_open(append_flags) is False

    assert LinuxAuditAdapter._is_writable_open(truncate_flags) is True
    assert LinuxAuditAdapter._is_truncating_open(truncate_flags) is True


def test_successful_delete_event_preserves_actor_and_file_identity():
    lines = [
        'type=SYSCALL msg=audit(1797422403.123:1006): arch=c000003e syscall=87 success=yes exit=0 auid=1000 uid=1000 euid=1000 ses=10 pid=5002 comm="rm"',
        'type=PATH msg=audit(1797422403.123:1006): item=0 name="/tmp/deleted.txt" inode=302 dev=08:01 nametype=DELETE',
    ]

    adapter = LinuxAuditAdapter("HOST-001")
    results = adapter.normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "DELETED"
    assert results[0].file_path == "/tmp/deleted.txt"
    assert results[0].object_identity.object_id == "302"
    assert results[0].object_identity.volume_id == "08:01"
    assert results[0].principal_id == "1000"
    assert results[0].login_principal_id == "1000"
    assert results[0].session_id == "10"


def test_successful_rename_event_preserves_both_paths_and_actor():
    lines = [
        'type=SYSCALL msg=audit(1798653953.097:5528437): arch=c000003e syscall=316 success=yes exit=0 auid=1000 uid=1000 euid=1000 ses=2 pid=8628 comm="mv"',
        'type=PATH msg=audit(1798653953.097:5528437): item=0 name="/tmp/uas_final_demo/" inode=2883645 dev=08:02 nametype=PARENT',
        'type=PATH msg=audit(1798653953.097:5528437): item=1 name="/tmp/uas_final_demo/" inode=2883645 dev=08:02 nametype=PARENT',
        'type=PATH msg=audit(1798653953.097:5528437): item=2 name="/tmp/uas_final_demo/uas_rename_source.txt" inode=2883653 dev=08:02 nametype=DELETE',
        'type=PATH msg=audit(1798653953.097:5528437): item=3 name="/tmp/uas_final_demo/uas_rename_destination.txt" inode=2883653 dev=08:02 nametype=CREATE',
    ]

    adapter = LinuxAuditAdapter("HOST-001")
    results = adapter.normalize(lines)

    assert len(results) == 1
    record = results[0]

    assert record.event_type == "RENAMED"
    assert record.file_path == "/tmp/uas_final_demo/uas_rename_destination.txt"
    assert record.previous_path == "/tmp/uas_final_demo/uas_rename_source.txt"
    assert record.object_identity.object_id == "2883653"
    assert record.object_identity.volume_id == "08:02"
    assert record.principal_id == "1000"
    assert record.login_principal_id == "1000"
    assert record.session_id == "2"
    assert record.process_name == "mv"


def test_rename_over_existing_destination_matches_source_inode():
    lines = [
        'type=SYSCALL msg=audit(1798653953.236:6017352): arch=c000003e syscall=264 success=yes exit=0 auid=1000 uid=1000 euid=1000 ses=2 pid=9164 comm="mv"',
        'type=PATH msg=audit(1798653953.236:6017352): item=4 name="/tmp/uas_final_demo/uas_rename_destination.txt" inode=2883656 dev=08:02 nametype=CREATE',
        'type=PATH msg=audit(1798653953.236:6017352): item=3 name="/tmp/uas_final_demo/uas_rename_destination.txt" inode=2883653 dev=08:02 nametype=DELETE',
        'type=PATH msg=audit(1798653953.236:6017352): item=2 name="/tmp/uas_final_demo/uas_rename_source.txt" inode=2883656 dev=08:02 nametype=DELETE',
        'type=PATH msg=audit(1798653953.236:6017352): item=1 name="/tmp/uas_final_demo/" inode=2883645 dev=08:02 nametype=PARENT',
    ]

    adapter = LinuxAuditAdapter("HOST-001")
    results = adapter.normalize(lines)

    assert len(results) == 1

    record = results[0]

    assert record.event_type == "RENAMED"
    assert record.file_path == "/tmp/uas_final_demo/uas_rename_destination.txt"
    assert record.previous_path == "/tmp/uas_final_demo/uas_rename_source.txt"
    assert record.object_identity.object_id == "2883656"
    assert record.object_identity.volume_id == "08:02"
    assert record.principal_id == "1000"
    assert record.login_principal_id == "1000"
    assert record.session_id == "2"
