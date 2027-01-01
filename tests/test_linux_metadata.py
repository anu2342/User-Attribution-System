
import pytest

from app.adapters.linux import LinuxAuditAdapter


@pytest.mark.parametrize(
    "number",
    ["90", "92", "94", "132", "188", "189",
     "197", "198", "235", "260", "268", "280"],
)
def test_successful_metadata_operation(number):
    lines = [
        f'type=SYSCALL msg=audit(1797422403.123:9001): '
        f'arch=c000003e syscall={number} success=yes '
        'exit=0 pid=100 uid=1000 euid=1000 auid=1000 ses=1',
        'type=PATH msg=audit(1797422403.123:9001): '
        'item=0 name="/tmp/metadata.txt" inode=301 '
        'dev=08:01 nametype=NORMAL',
    ]

    records = LinuxAuditAdapter(host_id="TEST-HOST").normalize(lines)

    assert len(records) == 1
    record = records[0]
    assert record.event_type == "METADATA_CHANGED"
    assert record.file_path == "/tmp/metadata.txt"
    assert record.principal_id == "1000"
    assert record.operation_successful is True
    assert record.independent_source_trusted is False


@pytest.mark.parametrize(
    "arch,success,number",
    [
        ("c000003e", "no", "90"),
        ("40000003", "yes", "90"),
        ("c000003e", "yes", "191"),
    ],
)
def test_metadata_rejects_unsupported_or_failed_operation(
    arch, success, number
):
    lines = [
        f'type=SYSCALL msg=audit(1797422403.123:9002): '
        f'arch={arch} syscall={number} success={success} '
        'pid=100 euid=1000',
        'type=PATH msg=audit(1797422403.123:9002): '
        'item=0 name="/tmp/metadata.txt" inode=301 '
        'dev=08:01 nametype=NORMAL',
    ]

    records = LinuxAuditAdapter(host_id="TEST-HOST").normalize(lines)

    assert not any(
        r.event_type == "METADATA_CHANGED" for r in records
    )


@pytest.mark.parametrize("number", ["91", "93", "190", "199"])
@pytest.mark.parametrize("tracked", [True, False])
def test_fd_metadata_operation(number, tracked):
    lines = [
        'type=SYSCALL msg=audit(1797422403.123:9100): '
        'arch=c000003e syscall=257 success=yes exit=3 '
        'pid=100 euid=1000 a2=2',
        'type=PATH msg=audit(1797422403.123:9100): '
        'item=0 name="/tmp/metadata.txt" inode=301 '
        'dev=08:01 nametype=NORMAL',
        f'type=SYSCALL msg=audit(1797422404.123:9101): '
        f'arch=c000003e syscall={number} success=yes exit=0 '
        f'pid=100 euid=1000 a0={3 if tracked else 4}',
    ]

    records = LinuxAuditAdapter(
        host_id="TEST-HOST"
    ).normalize(lines)

    metadata = [
        r for r in records
        if r.event_type == "METADATA_CHANGED"
    ]

    assert len(metadata) == int(tracked)

    if tracked:
        assert metadata[0].file_path == "/tmp/metadata.txt"
        assert metadata[0].object_identity.object_id == "301"
        assert metadata[0].principal_id == "1000"
        assert metadata[0].independent_source_trusted is False
