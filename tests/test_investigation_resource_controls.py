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

    semaphore = asyncio.Semaphore(
        worker.MAX_CONCURRENT_INVESTIGATIONS
    )

    monkeypatch.setattr(
        worker,
        "investigation_slots",
        lambda: semaphore,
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
        "investigation_slots",
        lambda: semaphore,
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



@pytest.mark.asyncio
async def test_nested_investigation_does_not_deadlock(monkeypatch):
    semaphore = asyncio.Semaphore(1)

    monkeypatch.setattr(
        worker, "investigation_slots",
        lambda: semaphore,
    )

    class Request:
        def model_dump(self, mode):
            return {}

    async def execute(*args, **kwargs):
        return {"status": "SUCCESS"}

    async def process(job_id, request_data):
        result = await worker.run_investigation(Request())
        assert result["status"] == "SUCCESS"

    monkeypatch.setattr(
        worker, "execute_with_timeout", execute
    )

    monkeypatch.setattr(
        worker, "process_claimed_job", process
    )

    await asyncio.wait_for(
        worker.process_attribution_job("JOB-001", {}),
        timeout=2,
    )

    assert not semaphore.locked()
    assert len(worker._slot_owners) == 0


@pytest.mark.asyncio
async def test_mixed_callers_share_concurrency_limit(monkeypatch):
    active = 0
    peak = 0

    semaphore = asyncio.Semaphore(2)

    monkeypatch.setattr(
        worker, "investigation_slots",
        lambda: semaphore,
    )

    class Request:
        def model_dump(self, mode):
            return {}

    async def execute(*args, **kwargs):
        nonlocal active, peak

        active += 1
        peak = max(peak, active)

        try:
            await asyncio.sleep(0.02)
            return {"status": "SUCCESS"}
        finally:
            active -= 1

    async def process(job_id, request_data):
        await worker.run_investigation(Request())

    monkeypatch.setattr(
        worker, "execute_with_timeout", execute
    )

    monkeypatch.setattr(
        worker, "process_claimed_job", process
    )

    tasks = [
        worker.process_attribution_job(str(i), {})
        for i in range(5)
    ] + [
        worker.run_investigation(Request())
        for _ in range(5)
    ]

    await asyncio.wait_for(
        asyncio.gather(*tasks),
        timeout=5,
    )

    assert peak == 2
    assert active == 0
    assert len(worker._slot_owners) == 0


@pytest.mark.asyncio
async def test_cancelled_job_releases_slot(monkeypatch):
    semaphore = asyncio.Semaphore(1)
    started = asyncio.Event()

    monkeypatch.setattr(
        worker, "investigation_slots",
        lambda: semaphore,
    )

    async def process(job_id, request_data):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(
        worker, "process_claimed_job", process
    )

    task = asyncio.create_task(
        worker.process_attribution_job("JOB-CANCEL", {})
    )

    await asyncio.wait_for(started.wait(), timeout=2)

    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task

    assert not semaphore.locked()
    assert len(worker._slot_owners) == 0
