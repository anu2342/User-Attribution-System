
import hashlib

from app.adapters.linux import LinuxAuditAdapter


def test_linux_raw_data_and_digest():
    lines = [
        'type=SYSCALL msg=audit(1734000000.123:100): syscall=257 success=yes euid=1000 auid=1000 ses=2',
        'type=PATH msg=audit(1734000000.123:100): name="/tmp/test.txt" inode=12345 dev=08:01 nametype=CREATE',
    ]

    adapter = LinuxAuditAdapter(
        host_id="TEST-HOST",
        collector_id="TEST-COLLECTOR",
        collection_key_id="TEST-KEY",
    )

    results = adapter.normalize(lines)

    assert len(results) == 1

    record = results[0]
    expected_raw = "\n".join(lines)

    assert record.raw_event_data == expected_raw
    assert record.digest == hashlib.sha256(
        expected_raw.encode("utf-8")
    ).hexdigest()
    assert record.collector_id == "TEST-COLLECTOR"
    assert record.collection_key_id == "TEST-KEY"


def test_linux_events_have_separate_digests():
    lines = [
        'type=SYSCALL msg=audit(1734000000.123:100): syscall=257 success=yes euid=1000',
        'type=PATH msg=audit(1734000000.123:100): name="/tmp/a.txt" nametype=CREATE',
        'type=SYSCALL msg=audit(1734000001.123:101): syscall=257 success=yes euid=1000',
        'type=PATH msg=audit(1734000001.123:101): name="/tmp/b.txt" nametype=CREATE',
    ]

    results = LinuxAuditAdapter("TEST-HOST").normalize(lines)

    assert len(results) == 2
    assert results[0].digest != results[1].digest


def test_linux_digest_is_64_character_sha256():
    lines = [
        'type=SYSCALL msg=audit(1734000000.123:100): syscall=257 success=yes euid=1000',
        'type=PATH msg=audit(1734000000.123:100): name="/tmp/a.txt" nametype=CREATE',
    ]

    results = LinuxAuditAdapter("TEST-HOST").normalize(lines)

    assert len(results) == 1
    assert len(results[0].digest) == 64
