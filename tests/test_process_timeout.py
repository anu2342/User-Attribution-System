import asyncio
import time

import pytest

from app.workers.process_timeout import execute_with_timeout


def return_value(value):
    return value


def blocking_operation():
    time.sleep(30)


def failed_operation():
    raise RuntimeError("Controlled test failure")


@pytest.mark.asyncio
async def test_isolated_success():
    result = await execute_with_timeout(
        return_value, ("PASSED",), timeout=10
    )
    assert result == "PASSED"


@pytest.mark.asyncio
async def test_blocking_operation_timeout():
    started = time.monotonic()

    with pytest.raises(asyncio.TimeoutError):
        await execute_with_timeout(
            blocking_operation, timeout=1
        )

    assert time.monotonic() - started < 5


@pytest.mark.asyncio
async def test_isolated_failure():
    with pytest.raises(RuntimeError):
        await execute_with_timeout(
            failed_operation, timeout=10
        )


@pytest.mark.asyncio
async def test_invalid_timeout():
    with pytest.raises(ValueError):
        await execute_with_timeout(
            blocking_operation, timeout=0
        )


@pytest.mark.asyncio
async def test_worker_uses_isolated_execution(monkeypatch):
    from app.workers import worker
    from app.models.request import UserAttributionRequest
    from datetime import datetime, timezone

    request = UserAttributionRequest.model_validate({
        "schema_version": "1.0",
        "event_id": "ISOLATION-TEST",
        "host_id": "HOST-001",
        "os": "LINUX",
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "event_type": "MODIFIED",
        "file_path": "/tmp/test.txt",
        "previous_path": None,
        "file_identity": None,
        "change_window": None,
        "evidence_refs": [],
        "process_attribution_id": None,
    })

    async def fake_executor(function, args, timeout):
        assert function is worker.isolated_investigation
        assert args[0]["event_id"] == "ISOLATION-TEST"
        assert timeout == worker.JOB_TIMEOUT_SECONDS
        return {"isolated": True}

    monkeypatch.setattr(
        worker, "execute_with_timeout", fake_executor
    )

    assert await worker.run_investigation(request) == {
        "isolated": True
    }
