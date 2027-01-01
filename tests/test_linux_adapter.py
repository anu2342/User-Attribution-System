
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


def test_dup2_tracks_duplicated_file_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797422500.100:2001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=6000 comm="bash"',
        'type=PATH msg=audit(1797422500.100:2001): item=0 name="/tmp/dup2.txt" inode=400 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422500.101:2002): arch=c000003e syscall=33 success=yes exit=1 a0=0x3 a1=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6000 comm="bash"',
        'type=SYSCALL msg=audit(1797422500.102:2003): arch=c000003e syscall=1 success=yes exit=12 a0=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6000 comm="bash"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/dup2.txt"
    assert results[0].object_identity.object_id == "400"


def test_dup3_tracks_duplicated_file_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797422510.100:2011): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=6001 comm="python"',
        'type=PATH msg=audit(1797422510.100:2011): item=0 name="/tmp/dup3.txt" inode=401 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422510.101:2012): arch=c000003e syscall=292 success=yes exit=4 a0=0x3 a1=0x4 a2=0 auid=1000 uid=1000 euid=1000 ses=10 pid=6001 comm="python"',
        'type=SYSCALL msg=audit(1797422510.102:2013): arch=c000003e syscall=1 success=yes exit=15 a0=0x4 auid=1000 uid=1000 euid=1000 ses=10 pid=6001 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/dup3.txt"
    assert results[0].object_identity.object_id == "401"


def test_dup2_clears_close_on_exec_flag():
    lines = [
        'type=SYSCALL msg=audit(1797422530.100:2031): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x80001 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
        'type=PATH msg=audit(1797422530.100:2031): item=0 name="/tmp/dup2-cloexec.txt" inode=403 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422530.101:2032): arch=c000003e syscall=33 success=yes exit=5 a0=0x3 a1=0x5 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
        'type=SYSCALL msg=audit(1797422530.102:2033): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
        'type=SYSCALL msg=audit(1797422530.103:2034): arch=c000003e syscall=1 success=yes exit=12 a0=0x5 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/dup2-cloexec.txt"
    assert results[0].object_identity.object_id == "403"


def test_dup3_with_cloexec_closes_descriptor_after_execve():
    lines = [
        'type=SYSCALL msg=audit(1797422540.100:2041): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6004 comm="python"',
        'type=PATH msg=audit(1797422540.100:2041): item=0 name="/tmp/dup3-cloexec.txt" inode=404 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422540.101:2042): arch=c000003e syscall=292 success=yes exit=5 a0=0x3 a1=0x5 a2=0x80000 auid=1000 uid=1000 euid=1000 ses=10 pid=6004 comm="python"',
        'type=SYSCALL msg=audit(1797422540.102:2043): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6004 comm="python"',
        'type=SYSCALL msg=audit(1797422540.103:2044): arch=c000003e syscall=1 success=yes exit=12 a0=0x5 auid=1000 uid=1000 euid=1000 ses=10 pid=6004 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert results == []


def test_dup3_without_cloexec_preserves_descriptor_after_execve():
    lines = [
        'type=SYSCALL msg=audit(1797422550.100:2051): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6005 comm="python"',
        'type=PATH msg=audit(1797422550.100:2051): item=0 name="/tmp/dup3-no-cloexec.txt" inode=405 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422550.101:2052): arch=c000003e syscall=292 success=yes exit=5 a0=0x3 a1=0x5 a2=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=6005 comm="python"',
        'type=SYSCALL msg=audit(1797422550.102:2053): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6005 comm="python"',
        'type=SYSCALL msg=audit(1797422550.103:2054): arch=c000003e syscall=1 success=yes exit=12 a0=0x5 auid=1000 uid=1000 euid=1000 ses=10 pid=6005 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/dup3-no-cloexec.txt"
    assert results[0].object_identity.object_id == "405"


def test_fcntl_dupfd_tracks_duplicated_file_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797422520.100:2021): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=6002 comm="python"',
        'type=PATH msg=audit(1797422520.100:2021): item=0 name="/tmp/fcntl.txt" inode=402 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422520.101:2022): arch=c000003e syscall=72 success=yes exit=5 a0=0x3 a1=0 auid=1000 uid=1000 euid=1000 ses=10 pid=6002 comm="python"',
        'type=SYSCALL msg=audit(1797422520.102:2023): arch=c000003e syscall=1 success=yes exit=18 a0=0x5 auid=1000 uid=1000 euid=1000 ses=10 pid=6002 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fcntl.txt"
    assert results[0].object_identity.object_id == "402"


def test_fcntl_setfd_sets_cloexec_flag():
    lines = [
        'type=SYSCALL msg=audit(1797422560.100:2061): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6006 comm="python"',
        'type=PATH msg=audit(1797422560.100:2061): item=0 name="/tmp/fcntl-setfd.txt" inode=406 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422560.101:2062): arch=c000003e syscall=72 success=yes exit=0 a0=0x3 a1=0x2 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6006 comm="python"',
        'type=SYSCALL msg=audit(1797422560.102:2063): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6006 comm="python"',
        'type=SYSCALL msg=audit(1797422560.103:2064): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=6006 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert results == []


def test_fcntl_setfd_clears_cloexec_flag():
    lines = [
        'type=SYSCALL msg=audit(1797422570.100:2071): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x80001 auid=1000 uid=1000 euid=1000 ses=10 pid=6007 comm="python"',
        'type=PATH msg=audit(1797422570.100:2071): item=0 name="/tmp/fcntl-clearfd.txt" inode=407 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422570.101:2072): arch=c000003e syscall=72 success=yes exit=0 a0=0x3 a1=0x2 a2=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=6007 comm="python"',
        'type=SYSCALL msg=audit(1797422570.102:2073): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6007 comm="python"',
        'type=SYSCALL msg=audit(1797422570.103:2074): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=6007 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fcntl-clearfd.txt"
    assert results[0].object_identity.object_id == "407"


def test_fcntl_setfd_ignores_unsupported_flag_bits():
    lines = [
        'type=SYSCALL msg=audit(1797422576.100:2077): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6011 comm="python"',
        'type=PATH msg=audit(1797422576.100:2077): item=0 name="/tmp/fcntl-invalid-flags.txt" inode=410 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422576.101:2078): arch=c000003e syscall=72 success=yes exit=0 a0=0x3 a1=0x2 a2=0x2 auid=1000 uid=1000 euid=1000 ses=10 pid=6011 comm="python"',
        'type=SYSCALL msg=audit(1797422576.102:2079): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6011 comm="python"',
        'type=SYSCALL msg=audit(1797422576.103:2080): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=6011 comm="python"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fcntl-invalid-flags.txt"
    assert results[0].object_identity.object_id == "410"


def test_fcntl_setfd_failure_preserves_cloexec_state():
    lines = [
        'type=SYSCALL msg=audit(1797422580.100:2081): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6012 comm="python"',
        'type=PATH msg=audit(1797422580.100:2081): item=0 name="/tmp/fcntl-failed-setfd.txt" inode=411 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422580.101:2082): arch=c000003e syscall=72 success=no exit=-22 a0=0x3 a1=0x2 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6012 comm="python"',
        'type=SYSCALL msg=audit(1797422580.102:2083): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6012 comm="python"',
        'type=SYSCALL msg=audit(1797422580.103:2084): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=6012 comm="python"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fcntl-failed-setfd.txt"
    assert results[0].object_identity.object_id == "411"


def test_fcntl_setfd_ignores_untracked_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797422575.100:2075): arch=c000003e syscall=72 success=yes exit=0 a0=0x9 a1=0x2 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6010 comm="python"',
        'type=SYSCALL msg=audit(1797422575.101:2076): arch=c000003e syscall=1 success=yes exit=12 a0=0x9 auid=1000 uid=1000 euid=1000 ses=10 pid=6010 comm="python"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert results == []


def test_fcntl_getfd_preserves_cloexec_state():
    lines = [
        'type=SYSCALL msg=audit(1797422580.100:2081): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x80001 auid=1000 uid=1000 euid=1000 ses=10 pid=6008 comm="python"',
        'type=PATH msg=audit(1797422580.100:2081): item=0 name="/tmp/fcntl-getfd.txt" inode=408 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422580.101:2082): arch=c000003e syscall=72 success=yes exit=1 a0=0x3 a1=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6008 comm="python"',
        'type=SYSCALL msg=audit(1797422580.102:2083): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6008 comm="python"',
        'type=SYSCALL msg=audit(1797422580.103:2084): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=6008 comm="python"',
    ]
    results = LinuxAuditAdapter("HOST-001").normalize(lines)
    assert results == []


def test_fcntl_getfd_preserves_descriptor_without_cloexec():
    lines = [
        'type=SYSCALL msg=audit(1797422590.100:2091): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6009 comm="python"',
        'type=PATH msg=audit(1797422590.100:2091): item=0 name="/tmp/fcntl-getfd-no-cloexec.txt" inode=409 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422590.101:2092): arch=c000003e syscall=72 success=yes exit=0 a0=0x3 a1=0x1 auid=1000 uid=1000 euid=1000 ses=10 pid=6009 comm="python"',
        'type=SYSCALL msg=audit(1797422590.102:2093): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6009 comm="python"',
        'type=SYSCALL msg=audit(1797422590.103:2094): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=6009 comm="python"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fcntl-getfd-no-cloexec.txt"
    assert results[0].object_identity.object_id == "409"


def test_fork_inherits_tracked_file_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797422600.100:3001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=7000 comm="python3"',
        'type=PATH msg=audit(1797422600.100:3001): item=0 name="/tmp/fork.txt" inode=500 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422600.101:3002): arch=c000003e syscall=56 success=yes exit=7001 a0=0x1200011 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=7000 comm="python3"',
        'type=SYSCALL msg=audit(1797422600.102:3003): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=7001 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fork.txt"
    assert results[0].object_identity.object_id == "500"


def test_close_range_removes_tracked_file_descriptors():
    lines = [
        'type=SYSCALL msg=audit(1797422700.100:4001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=8000 comm="python3"',
        'type=PATH msg=audit(1797422700.100:4001): item=0 name="/tmp/close-range.txt" inode=600 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422700.101:4002): arch=c000003e syscall=436 success=yes exit=0 a0=0x3 a1=0xffffffff a2=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=8000 comm="python3"',
        'type=SYSCALL msg=audit(1797422700.102:4003): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=8000 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert results == []


def test_pwritev_tracks_file_descriptor_write():
    lines = [
        'type=SYSCALL msg=audit(1797422800.100:5001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9000 comm="python3"',
        'type=PATH msg=audit(1797422800.100:5001): item=0 name="/tmp/pwritev.txt" inode=700 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422800.101:5002): arch=c000003e syscall=296 success=yes exit=24 a0=0x3 a1=0x1234 a2=0x2 auid=1000 uid=1000 euid=1000 ses=10 pid=9000 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/pwritev.txt"
    assert results[0].object_identity.object_id == "700"


def test_clone_with_clone_files_shares_descriptor_table():
    lines = [
        'type=SYSCALL msg=audit(1797422900.100:6001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9100 comm="python3"',
        'type=PATH msg=audit(1797422900.100:6001): item=0 name="/tmp/shared-fd.txt" inode=800 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422900.101:6002): arch=c000003e syscall=56 success=yes exit=9101 a0=0x1200411 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9100 comm="python3"',
        'type=SYSCALL msg=audit(1797422900.102:6003): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9101 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/shared-fd.txt"
    assert results[0].object_identity.object_id == "800"


def test_close_range_unshare_preserves_parent_descriptor_table():
    lines = [
        'type=SYSCALL msg=audit(1797423000.100:7001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9200 comm="python3"',
        'type=PATH msg=audit(1797423000.100:7001): item=0 name="/tmp/unshare.txt" inode=900 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423000.101:7002): arch=c000003e syscall=56 success=yes exit=9201 a0=0x1200411 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9200 comm="python3"',
        'type=SYSCALL msg=audit(1797423000.102:7003): arch=c000003e syscall=436 success=yes exit=0 a0=0x3 a1=0x3 a2=0x2 auid=1000 uid=1000 euid=1000 ses=10 pid=9201 comm="python3"',
        'type=SYSCALL msg=audit(1797423000.103:7004): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9201 comm="python3"',
        'type=SYSCALL msg=audit(1797423000.104:7005): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9200 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/unshare.txt"
    assert results[0].object_identity.object_id == "900"


def test_raw_linux_audit_hex_open_flags_are_parsed_correctly():
    lines = [
        'type=SYSCALL msg=audit(1798796700.099:992713): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7fe7f9ba8820 a2=80241 a3=1b4 items=2 ppid=3288 pid=3968 auid=1000 uid=1000 euid=1000 ses=2 comm="python3"',
        'type=PATH msg=audit(1798796700.099:992713): item=0 name="/tmp/uas_live_test/" inode=2883607 dev=08:02 nametype=PARENT',
        'type=PATH msg=audit(1798796700.099:992713): item=1 name="/tmp/uas_live_test/uas_immediate_test.txt" inode=2883720 dev=08:02 nametype=CREATE',
        'type=SYSCALL msg=audit(1798796700.101:992714): arch=c000003e syscall=1 success=yes exit=25 a0=3 a1=7fe7f9a27d10 a2=19 a3=7fe7fa21aa40 ppid=3288 pid=3968 auid=1000 uid=1000 euid=1000 ses=2 comm="python3"',
    ]

    adapter = LinuxAuditAdapter(
        host_id="LIVE-LINUX-TEST",
        uid_resolver=lambda uid: "abhi" if uid == "1000" else None,
    )

    results = adapter.normalize(lines)

    assert len(results) == 2
    assert [record.event_type for record in results] == [
        "CREATED",
        "MODIFIED",
    ]

    modified = results[1]
    assert modified.file_path == "/tmp/uas_live_test/uas_immediate_test.txt"
    assert modified.process_id == "3968"
    assert modified.username == "abhi"
    assert modified.login_principal_id == "1000"
    assert modified.session_id == "2"


def test_execve_closes_tracked_close_on_exec_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797423000.100:7001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_CLOEXEC auid=1000 uid=1000 euid=1000 ses=10 pid=10000 comm="python3"',
        'type=PATH msg=audit(1797423000.100:7001): item=0 name="/tmp/cloexec.txt" inode=700 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423000.101:7002): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=10000 comm="python3"',
        'type=SYSCALL msg=audit(1797423000.102:7003): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=10000 comm="new-program"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert results == []


def test_close_range_cloexec_closes_descriptor_after_execve():
    lines = [
        'type=SYSCALL msg=audit(1797423100.100:7101): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY auid=1000 uid=1000 euid=1000 ses=10 pid=10001 comm="python3"',
        'type=PATH msg=audit(1797423100.100:7101): item=0 name="/tmp/close-range-cloexec.txt" inode=701 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423100.101:7102): arch=c000003e syscall=436 success=yes exit=0 a0=0x3 a1=0x3 a2=0x4 auid=1000 uid=1000 euid=1000 ses=10 pid=10001 comm="python3"',
        'type=SYSCALL msg=audit(1797423100.102:7103): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=10001 comm="python3"',
        'type=SYSCALL msg=audit(1797423100.103:7104): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=10001 comm="new-program"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert results == []


def test_fcntl_dupfd_clears_close_on_exec_flag():
    lines = [
        'type=SYSCALL msg=audit(1797422530.100:2031): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_CLOEXEC auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
        'type=PATH msg=audit(1797422530.100:2031): item=0 name="/tmp/fcntl-cloexec.txt" inode=403 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797422530.101:2032): arch=c000003e syscall=72 success=yes exit=5 a0=0x3 a1=0 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
        'type=SYSCALL msg=audit(1797422530.102:2033): arch=c000003e syscall=59 success=yes exit=0 a0=0x1234 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
        'type=SYSCALL msg=audit(1797422530.103:2034): arch=c000003e syscall=1 success=yes exit=12 a0=0x5 auid=1000 uid=1000 euid=1000 ses=10 pid=6003 comm="python"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fcntl-cloexec.txt"


def test_creat_tracks_file_descriptor_write():
    lines = [
        'type=SYSCALL msg=audit(1797423100.100:8001): arch=c000003e syscall=85 success=yes exit=3 a0=0x1234 a1=0x1b4 auid=1000 uid=1000 euid=1000 ses=10 pid=9300 comm="python3"',
        'type=PATH msg=audit(1797423100.100:8001): item=0 name="/tmp/creat.txt" inode=1000 dev=08:01 nametype=CREATE',
        'type=SYSCALL msg=audit(1797423100.101:8002): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9300 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 2
    assert results[0].event_type == "CREATED"
    assert results[1].event_type == "MODIFIED"
    assert results[1].file_path == "/tmp/creat.txt"
    assert results[1].object_identity.object_id == "1000"


def test_exit_group_clears_stale_descriptor_state():
    lines = [
        'type=SYSCALL msg=audit(1797423200.100:8101): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9400 comm="python3"',
        'type=PATH msg=audit(1797423200.100:8101): item=0 name="/tmp/stale-fd.txt" inode=1100 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423200.101:8102): arch=c000003e syscall=231 success=yes exit=0 a0=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9400 comm="python3"',
        'type=SYSCALL msg=audit(1797423200.102:8103): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9400 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert results == []


def test_child_exit_preserves_parent_descriptor_table():
    lines = [
        'type=SYSCALL msg=audit(1797423300.100:8201): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9500 comm="python3"',
        'type=PATH msg=audit(1797423300.100:8201): item=0 name="/tmp/parent-after-child-exit.txt" inode=1200 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423300.101:8202): arch=c000003e syscall=56 success=yes exit=9501 a0=0x1200011 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9500 comm="python3"',
        'type=SYSCALL msg=audit(1797423300.102:8203): arch=c000003e syscall=60 success=yes exit=0 a0=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9501 comm="python3"',
        'type=SYSCALL msg=audit(1797423300.103:8204): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9500 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/parent-after-child-exit.txt"
    assert results[0].object_identity.object_id == "1200"


def test_clone_files_child_exit_preserves_parent_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797423400.100:8301): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9600 comm="python3"',
        'type=PATH msg=audit(1797423400.100:8301): item=0 name="/tmp/shared-child-exit.txt" inode=1300 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423400.101:8302): arch=c000003e syscall=56 success=yes exit=9601 a0=0x400 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9600 comm="python3"',
        'type=SYSCALL msg=audit(1797423400.102:8303): arch=c000003e syscall=60 success=yes exit=0 a0=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9601 comm="python3"',
        'type=SYSCALL msg=audit(1797423400.103:8304): arch=c000003e syscall=1 success=yes exit=12 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=9600 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/shared-child-exit.txt"


def test_truncate_tracks_path_modification():
    lines = [
        'type=SYSCALL msg=audit(1797423500.100:8401): arch=c000003e syscall=76 success=yes exit=0 a0=0x1234 a1=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9700 comm="python3"',
        'type=PATH msg=audit(1797423500.100:8401): item=0 name="/tmp/truncate.txt" inode=1400 dev=08:01 nametype=NORMAL',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/truncate.txt"
    assert results[0].object_identity.object_id == "1400"


def test_ftruncate_tracks_file_descriptor_modification():
    lines = [
        'type=SYSCALL msg=audit(1797423600.100:8501): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9800 comm="python3"',
        'type=PATH msg=audit(1797423600.100:8501): item=0 name="/tmp/ftruncate.txt" inode=1500 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423600.101:8502): arch=c000003e syscall=77 success=yes exit=0 a0=0x3 a1=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9800 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/ftruncate.txt"
    assert results[0].object_identity.object_id == "1500"


def test_pwritev2_tracks_file_descriptor_write():
    lines = [
        'type=SYSCALL msg=audit(1797423700.100:8601): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=9900 comm="python3"',
        'type=PATH msg=audit(1797423700.100:8601): item=0 name="/tmp/pwritev2.txt" inode=1600 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423700.101:8602): arch=c000003e syscall=328 success=yes exit=12 a0=0x3 a1=0x1234 a2=0x2 a3=0x0 a4=0x0 a5=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=9900 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/pwritev2.txt"
    assert results[0].object_identity.object_id == "1600"


def test_creat_truncating_existing_file_emits_modified():
    lines = [
        'type=SYSCALL msg=audit(1797423800.100:8701): arch=c000003e syscall=85 success=yes exit=3 a0=0x1234 a1=0x1b4 auid=1000 uid=1000 euid=1000 ses=10 pid=10000 comm="python3"',
        'type=PATH msg=audit(1797423800.100:8701): item=0 name="/tmp/creat-existing.txt" inode=1700 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423800.101:8702): arch=c000003e syscall=1 success=yes exit=5 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=10000 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 2
    assert all(record.event_type == "MODIFIED" for record in results)
    assert all(record.file_path == "/tmp/creat-existing.txt" for record in results)


def test_clone_files_parent_exit_preserves_child_descriptor():
    lines = [
        'type=SYSCALL msg=audit(1797423900.100:8801): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=10100 comm="python3"',
        'type=PATH msg=audit(1797423900.100:8801): item=0 name="/tmp/shared-parent-exit.txt" inode=1800 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797423900.101:8802): arch=c000003e syscall=56 success=yes exit=10101 a0=0x400 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=10100 comm="python3"',
        'type=SYSCALL msg=audit(1797423900.102:8803): arch=c000003e syscall=60 success=yes exit=0 a0=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=10100 comm="python3"',
        'type=SYSCALL msg=audit(1797423900.103:8804): arch=c000003e syscall=1 success=yes exit=8 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=10101 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/shared-parent-exit.txt"


def test_clone_files_last_process_exit_clears_shared_descriptors():
    lines = [
        'type=SYSCALL msg=audit(1797424000.100:8901): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=10200 comm="python3"',
        'type=PATH msg=audit(1797424000.100:8901): item=0 name="/tmp/shared-last-exit.txt" inode=1900 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797424000.101:8902): arch=c000003e syscall=56 success=yes exit=10201 a0=0x400 a1=0x0 a2=0x0 a3=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=10200 comm="python3"',
        'type=SYSCALL msg=audit(1797424000.102:8903): arch=c000003e syscall=60 success=yes exit=0 a0=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=10200 comm="python3"',
        'type=SYSCALL msg=audit(1797424000.103:8904): arch=c000003e syscall=60 success=yes exit=0 a0=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=10201 comm="python3"',
        'type=SYSCALL msg=audit(1797424000.104:8905): arch=c000003e syscall=1 success=yes exit=8 a0=0x3 auid=1000 uid=1000 euid=1000 ses=10 pid=10201 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert results == []


def test_fallocate_tracks_file_descriptor_modification():
    lines = [
        'type=SYSCALL msg=audit(1797424100.100:9001): arch=c000003e syscall=257 success=yes exit=3 a0=AT_FDCWD a1=0x1234 a2=O_WRONLY|O_APPEND auid=1000 uid=1000 euid=1000 ses=10 pid=10300 comm="python3"',
        'type=PATH msg=audit(1797424100.100:9001): item=0 name="/tmp/fallocate.txt" inode=2000 dev=08:01 nametype=NORMAL',
        'type=SYSCALL msg=audit(1797424100.101:9002): arch=c000003e syscall=285 success=yes exit=0 a0=0x3 a1=0x0 a2=0x1000 a3=0x1000 a4=0x0 auid=1000 uid=1000 euid=1000 ses=10 pid=10300 comm="python3"',
    ]

    results = LinuxAuditAdapter("HOST-001").normalize(lines)

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"
    assert results[0].file_path == "/tmp/fallocate.txt"
    assert results[0].object_identity.object_id == "2000"
