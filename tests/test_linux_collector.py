import subprocess
from unittest.mock import patch

import pytest

from app.adapters.linux_collector import LinuxAuditCollector


def test_collect_returns_audit_records():
    output = (
        'type=SYSCALL msg=audit(1734000000.123:100): success=yes\n'
        'type=PATH msg=audit(1734000000.123:100): name="/tmp/test.txt"\n'
        'unrelated output\n'
    )

    mock_result = subprocess.CompletedProcess(
        args=["ausearch"],
        returncode=0,
        stdout=output,
        stderr="",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run",
        return_value=mock_result,
    ) as mock_run:
        records = LinuxAuditCollector().collect(max_events=100)

    assert len(records) == 2
    assert all("type=" in record for record in records)
    mock_run.assert_called_once()


def test_collect_limits_number_of_events():
    output = "\n".join(
        f"type=PATH msg=audit(1734000000.123:{i}): name=/tmp/{i}.txt"
        for i in range(1, 6)
    )

    mock_result = subprocess.CompletedProcess(
        args=["ausearch"],
        returncode=0,
        stdout=output,
        stderr="",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run",
        return_value=mock_result,
    ):
        records = LinuxAuditCollector().collect(max_events=2)

    assert len(records) == 2


@pytest.mark.parametrize("max_events", [0, -1, 1001])
def test_collect_rejects_invalid_max_events(max_events):
    with pytest.raises(ValueError):
        LinuxAuditCollector().collect(max_events=max_events)


def test_collect_handles_missing_ausearch():
    with patch(
        "app.adapters.linux_collector.subprocess.run",
        side_effect=FileNotFoundError,
    ):
        with pytest.raises(RuntimeError, match="ausearch is not installed"):
            LinuxAuditCollector().collect()


def test_collect_handles_timeout():
    with patch(
        "app.adapters.linux_collector.subprocess.run",
        side_effect=subprocess.TimeoutExpired("ausearch", 30),
    ):
        with pytest.raises(RuntimeError, match="timed out"):
            LinuxAuditCollector().collect()


def test_collect_handles_command_failure():
    mock_result = subprocess.CompletedProcess(
        args=["ausearch"],
        returncode=2,
        stdout="",
        stderr="Permission denied",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run",
        return_value=mock_result,
    ):
        with pytest.raises(RuntimeError, match="Permission denied"):
            LinuxAuditCollector().collect()


def test_collect_accepts_no_matching_events():
    mock_result = subprocess.CompletedProcess(
        args=["ausearch"],
        returncode=1,
        stdout="",
        stderr="No matches",
    )

    with patch(
        "app.adapters.linux_collector.subprocess.run",
        return_value=mock_result,
    ):
        records = LinuxAuditCollector().collect()

    assert records == []