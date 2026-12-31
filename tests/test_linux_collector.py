from unittest.mock import patch

import pytest

from app.adapters.linux_collector import LinuxAuditCollector


@pytest.fixture
def audit_log(tmp_path, monkeypatch):
    log = tmp_path / "audit.log"

    monkeypatch.setenv("UAS_LINUX_AUDIT_LOG", str(log))
    monkeypatch.setenv(
        "UAS_LINUX_AUDIT_KEYS",
        "uas_live_test,uas_write_syscalls",
    )

    monkeypatch.setattr(
        "app.adapters.linux_collector.load_dotenv",
        lambda *args, **kwargs: None,
    )

    return log


def make_event(event_id, key="uas_live_test"):
    return (
        f'type=SYSCALL msg=audit(1734000000.123:{event_id}): '
        f'arch=x86_64 syscall=openat success=yes pid=100 '
        f'key="{key}"\n'
        f'type=PATH msg=audit(1734000000.123:{event_id}): '
        f'name="/tmp/test{event_id}.txt"\n'
    )


def test_collect_returns_audit_records(audit_log):
    audit_log.write_text(make_event(100), encoding="utf-8")

    records = LinuxAuditCollector().collect(max_events=100)

    assert len(records) == 2
    assert all("type=" in record for record in records)


def test_collect_limits_number_of_events(audit_log):
    audit_log.write_text(
        "".join(make_event(i) for i in range(1, 6)),
        encoding="utf-8",
    )

    records = LinuxAuditCollector().collect(max_events=2)

    assert len(records) == 4
    assert sum("type=PATH" in line for line in records) == 2


@pytest.mark.parametrize("max_events", [0, -1, 1001])
def test_collect_rejects_invalid_max_events(max_events):
    with pytest.raises(ValueError):
        LinuxAuditCollector().collect(max_events=max_events)


def test_collect_accepts_no_matching_events(audit_log):
    audit_log.write_text(
        'type=SYSCALL msg=audit(1734000000.123:100): '
        'success=yes key="unrelated"\n',
        encoding="utf-8",
    )

    records = LinuxAuditCollector().collect()

    assert records == []


def test_collect_includes_matching_write_events(audit_log):
    audit_log.write_text(
        make_event(100)
        + (
            'type=SYSCALL msg=audit(1734000001.123:101): '
            'syscall=write success=yes exit=23 a0=3 '
            'pid=100 key="uas_write_syscalls"\n'
        ),
        encoding="utf-8",
    )

    records = LinuxAuditCollector().collect()

    assert any("type=PATH" in line for line in records)
    assert any("syscall=write" in line for line in records)


def test_collect_ignores_write_events_from_other_processes(audit_log):
    audit_log.write_text(
        make_event(100)
        + (
            'type=SYSCALL msg=audit(1734000001.123:101): '
            'syscall=write success=yes exit=23 a0=3 '
            'pid=200 key="uas_write_syscalls"\n'
        ),
        encoding="utf-8",
    )

    records = LinuxAuditCollector().collect()

    assert not any("syscall=write" in line for line in records)


def test_check_forwarding_uses_configurable_settings(tmp_path, monkeypatch):
    config = tmp_path / "custom-rsyslog.conf"
    config.write_text(
        '''
module(load="imfile")
input(type="imfile" File="/custom/audit/events.log")
action(
    type="omfwd"
    target="10.20.30.40"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="custom-audit-server"
)
''',
        encoding="utf-8",
    )

    monkeypatch.setenv("UAS_LINUX_RSYSLOG_CONFIG", str(config))
    monkeypatch.setenv("UAS_LINUX_AUDIT_LOG", "/custom/audit/events.log")
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_HOST", "10.20.30.40")
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_TLS_PEER", "custom-audit-server")

    findings = LinuxAuditCollector._check_forwarding()

    assert findings == []


def test_check_audit_status_uses_configurable_auditctl_path(monkeypatch):
    monkeypatch.setenv(
        "UAS_LINUX_AUDITCTL_PATH",
        "/custom/sbin/auditctl",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run"
    ) as run:
        run.return_value.returncode = 0
        run.return_value.stdout = (
            "enabled 1\n"
            "failure 1\n"
            "lost 0\n"
            "backlog_limit 8192\n"
            "backlog_wait_time 60000\n"
            "loginuid_immutable 1 locked\n"
        )

        findings = LinuxAuditCollector._check_audit_status()

    assert findings == []
    assert run.call_args.args[0] == [
        "sudo",
        "-n",
        "/custom/sbin/auditctl",
        "-s",
    ]


def test_collect_ignores_malformed_event_ids(audit_log):
    audit_log.write_text(
        'type=SYSCALL msg=audit(invalid:100): '
        'success=yes pid=100 key="uas_live_test"\n'
        'type=PATH msg=audit(invalid:100): '
        'name="/tmp/invalid.txt"\n'
        + make_event(101),
        encoding="utf-8",
    )

    records = LinuxAuditCollector().collect()

    assert records
    assert all("invalid:100" not in line for line in records)
    assert any("1734000000.123:101" in line for line in records)

def test_collect_ignores_malformed_event_ids(audit_log):
    audit_log.write_text(
        'type=SYSCALL msg=audit(invalid:100): '
        'success=yes pid=100 key="uas_live_test"\n'
        'type=PATH msg=audit(invalid:100): '
        'name="/tmp/invalid.txt"\n'
        + make_event(101),
        encoding="utf-8",
    )

    records = LinuxAuditCollector().collect()

    assert records
    assert all("invalid:100" not in line for line in records)
    assert any("1734000000.123:101" in line for line in records)


def test_check_log_permissions_detects_world_writable_log(audit_log):
    audit_log.write_text("audit test\n", encoding="utf-8")
    audit_log.chmod(0o666)

    findings = LinuxAuditCollector._check_log_permissions([audit_log])

    assert any(
        "writable by group or others" in finding
        for finding in findings
    )


def test_check_audit_status_detects_command_failure(monkeypatch):
    monkeypatch.setenv(
        "UAS_LINUX_AUDITCTL_PATH",
        "/custom/sbin/auditctl",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run"
    ) as run:
        run.return_value.returncode = 1
        run.return_value.stdout = ""

        findings = LinuxAuditCollector._check_audit_status()

    assert findings == [
        "Linux audit subsystem status could not be verified"
    ]


def test_check_audit_status_detects_command_timeout(monkeypatch):
    monkeypatch.setenv(
        "UAS_LINUX_AUDITCTL_PATH",
        "/custom/sbin/auditctl",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run",
        side_effect=__import__(
            "subprocess"
        ).TimeoutExpired(cmd="auditctl", timeout=5),
    ):
        findings = LinuxAuditCollector._check_audit_status()

    assert findings == [
        "Unable to inspect Linux audit subsystem status"
    ]


def test_collect_reads_rotated_audit_logs(audit_log):
    rotated_log = audit_log.parent / "audit.log.1"
    rotated_log.write_text(make_event(200), encoding="utf-8")

    records = LinuxAuditCollector().collect()

    assert len(records) == 2
    assert all("1734000000.123:200" in line for line in records)


def test_collect_reports_missing_audit_log(audit_log):
    collector = LinuxAuditCollector()

    records = collector.collect()

    assert records == []
    assert any(
        "audit log source is unavailable" in finding.lower()
        for finding in collector.integrity_findings
    )
