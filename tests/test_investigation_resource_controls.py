import asyncio

import pytest

from app.workers import worker
from app.workers.process_timeout import (
    execute_with_timeout,
    MAX_RESULT_BYTES,
)


def oversized_result():
    return b"x" * (MAX_RESULT_BYTES + 1)


def normal_result():
    return {"status": "SUCCESS"}


@pytest.mark.asyncio
async def test_oversized_result_rejected():
    with pytest.raises(RuntimeError):
        await execute_with_timeout(
            oversized_result,
            timeout=10,
        )


@pytest.mark.asyncio
async def test_normal_result_transfer():
    result = await execute_with_timeout(
        normal_result,
        timeout=10,
    )

    assert result == {"status": "SUCCESS"}


@pytest.mark.asyncio
async def test_concurrent_investigation_limit(monkeypatch):
    active = 0
    peak = 0

    monkeypatch.setattr(
        worker,
        "_investigation_slots",
        asyncio.Semaphore(
            worker.MAX_CONCURRENT_INVESTIGATIONS
        ),
    )

    class Request:
        def model_dump(self, mode):
            return {}

    async def fake_execute(*args, **kwargs):
        nonlocal active, peak

        active += 1
        peak = max(peak, active)

        try:
            await asyncio.sleep(0.03)
            return {"status": "SUCCESS"}
        finally:
            active -= 1

    monkeypatch.setattr(
        worker,
        "execute_with_timeout",
        fake_execute,
    )

    results = await asyncio.gather(
        *[
            worker.run_investigation(Request())
            for _ in range(10)
        ]
    )

    assert len(results) == 10
    assert peak == 2
    assert active == 0


@pytest.mark.asyncio
async def test_concurrency_slot_released_after_failure(monkeypatch):
    semaphore = asyncio.Semaphore(1)

    monkeypatch.setattr(
        worker,
        "_investigation_slots",
        semaphore,
    )

    class Request:
        def model_dump(self, mode):
            return {}

    async def failing_execute(*args, **kwargs):
        raise RuntimeError("Controlled failure")

    monkeypatch.setattr(
        worker,
        "execute_with_timeout",
        failing_execute,
    )

    with pytest.raises(RuntimeError):
        await worker.run_investigation(Request())

    assert not semaphore.locked()
