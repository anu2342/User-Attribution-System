from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.adapters.central_linux_collector import CentralLinuxAuditCollector


@pytest.fixture
def central_config(tmp_path, monkeypatch):
    key_file = tmp_path / "central_audit_key"
    key_file.write_text("test-key", encoding="utf-8")

    monkeypatch.setenv("UAS_CENTRAL_AUDIT_ENABLED", "true")
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_HOST", "192.168.56.109")
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_USER", "abhi")
    monkeypatch.setenv(
        "UAS_CENTRAL_AUDIT_LOG",
        "/var/log/remote-audit/abhi-VirtualBox-audit.log",
    )
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_SSH_KEY", str(key_file))
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.load_dotenv",
        lambda *args, **kwargs: None,
    )

    return key_file


def audit_line(event_id, record_type="SYSCALL"):
    return (
        f"type={record_type} msg=audit(1734000000.123:{event_id}): "
        f"success=yes pid=100\n"
    )


def test_collect_returns_latest_complete_central_events(
    central_config, monkeypatch
):
    output = (
        audit_line(100)
        + audit_line(100, "PATH")
        + audit_line(101)
        + audit_line(102)
        + audit_line(102, "PATH")
    )

    run = Mock(
        return_value=SimpleNamespace(
            returncode=0,
            stdout=output,
            stderr="",
        )
    )
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.subprocess.run",
        run,
    )

    records = CentralLinuxAuditCollector().collect(max_events=1)

    assert len(records) == 2
    assert all(":102):" in line for line in records)
    run.assert_called_once()


def test_collect_returns_empty_when_central_collection_disabled(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.load_dotenv",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_ENABLED", "false")
    run = Mock()
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.subprocess.run",
        run,
    )

    assert CentralLinuxAuditCollector().collect() == []
    run.assert_not_called()


@pytest.mark.parametrize("max_events", [0, -1, 1001])
def test_collect_rejects_invalid_max_events(max_events):
    with pytest.raises(ValueError):
        CentralLinuxAuditCollector().collect(max_events=max_events)


def test_collect_rejects_missing_ssh_key(central_config, tmp_path, monkeypatch):
    missing_key = tmp_path / "missing_key"
    monkeypatch.setenv("UAS_CENTRAL_AUDIT_SSH_KEY", str(missing_key))

    with pytest.raises(RuntimeError, match="SSH private key"):
        CentralLinuxAuditCollector().collect()


def test_collect_raises_when_ssh_command_fails(
    central_config, monkeypatch
):
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.subprocess.run",
        Mock(
            return_value=SimpleNamespace(
                returncode=255,
                stdout="",
                stderr="connection failed",
            )
        ),
    )

    with pytest.raises(RuntimeError, match="Central audit log retrieval failed"):
        CentralLinuxAuditCollector().collect()

def test_collect_rejects_missing_central_configuration(
    central_config, monkeypatch
):
    monkeypatch.delenv("UAS_CENTRAL_AUDIT_HOST")

    with pytest.raises(RuntimeError, match="configuration is incomplete"):
        CentralLinuxAuditCollector().collect()


def test_collect_for_event_ids_retrieves_exact_central_events(
    central_config, monkeypatch
):
    output = (
        "type=SYSCALL msg=audit(1734000000.123:100): success=yes\n"
        "type=PATH msg=audit(1734000000.123:100): name=/tmp/test.txt\n"
    )

    run = Mock(
        return_value=SimpleNamespace(
            returncode=0,
            stdout=output,
            stderr="",
        )
    )
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.subprocess.run",
        run,
    )

    records = CentralLinuxAuditCollector().collect_for_event_ids(
        ["1734000000.123:100"]
    )

    assert len(records) == 2
    assert all("1734000000.123:100" in line for line in records)
    remote_command = run.call_args.args[0][-1]
    assert "1734000000.123:100" in remote_command


def test_collect_for_event_ids_deduplicates_ids(
    central_config, monkeypatch
):
    run = Mock(
        return_value=SimpleNamespace(
            returncode=0,
            stdout="",
            stderr="",
        )
    )
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.subprocess.run",
        run,
    )

    CentralLinuxAuditCollector().collect_for_event_ids(
        ["1734000000.123:100", "1734000000.123:100"]
    )

    remote_command = run.call_args.args[0][-1]
    assert remote_command.count("1734000000.123:100") == 1


@pytest.mark.parametrize(
    "event_ids",
    [
        ["invalid-event-id"],
        ["1734000000.123:100; rm -rf /"],
    ],
)
def test_collect_for_event_ids_rejects_invalid_ids(event_ids):
    with pytest.raises(ValueError, match="invalid audit event ID"):
        CentralLinuxAuditCollector().collect_for_event_ids(event_ids)


def test_collect_for_event_ids_returns_empty_for_no_ids(
    central_config, monkeypatch
):
    run = Mock()
    monkeypatch.setattr(
        "app.adapters.central_linux_collector.subprocess.run",
        run,
    )

    assert CentralLinuxAuditCollector().collect_for_event_ids([]) == []
    run.assert_not_called()
