import asyncio
import importlib

import pytest
from fastapi import FastAPI

from app.workers import worker
from app.database import jobs

main = importlib.import_module("app.main")


@pytest.mark.asyncio
async def test_jobs_wait_before_claiming(monkeypatch):
    started = []
    release = asyncio.Event()

    async def process(job_id, request):
        started.append(job_id)
        await release.wait()

    monkeypatch.setattr(
        worker, "process_claimed_job", process
    )

    tasks = [
        asyncio.create_task(
            worker.process_attribution_job(str(i), {})
        )
        for i in range(6)
    ]

    try:
        await asyncio.sleep(0.05)

        assert len(started) == 2

    finally:
        release.set()
        await asyncio.gather(*tasks)

    assert len(started) == 6


@pytest.mark.asyncio
async def test_recovery_does_not_block_startup(monkeypatch):
    started = asyncio.Event()
    release = asyncio.Event()

    async def recover():
        started.set()
        await release.wait()

    monkeypatch.setattr(
        main, "initialize_database", lambda: None
    )

    monkeypatch.setattr(
        main, "periodic_job_recovery", recover
    )

    application = FastAPI()

    async with main.lifespan(application):
        await asyncio.wait_for(started.wait(), timeout=1)

        assert not application.state.recovery_task.done()

    assert application.state.recovery_task.done()


@pytest.mark.asyncio
async def test_recovery_concurrency(monkeypatch):
    active = 0
    peak = 0
    completed = []

    monkeypatch.setattr(
        worker, "recover_expired_leases", lambda: 0
    )

    monkeypatch.setattr(
        worker, "get_jobs_by_status",
        lambda status: [
            {"attribution_id": str(i), "request": {}}
            for i in range(8)
        ],
    )

    async def run(job_id, request):
        nonlocal active, peak

        active += 1
        peak = max(peak, active)

        await asyncio.sleep(0.02)

        completed.append(job_id)
        active -= 1

    monkeypatch.setattr(worker, "run_job", run)

    await worker.recover_pending_jobs()

    assert peak == 2
    assert len(completed) == 8


def test_separate_event_loop_slots():
    async def get_slots():
        return worker.investigation_slots()

    first = asyncio.run(get_slots())
    second = asyncio.run(get_slots())

    assert first is not second



@pytest.mark.asyncio
async def test_periodic_recovery_retries(monkeypatch):
    attempts = []
    completed = asyncio.Event()

    async def recover():
        attempts.append(True)

        if len(attempts) >= 3:
            completed.set()

    monkeypatch.setattr(
        worker, "recover_pending_jobs", recover
    )

    monkeypatch.setattr(
        worker, "RECOVERY_INTERVAL_SECONDS", 0.01
    )

    task = asyncio.create_task(
        worker.periodic_job_recovery()
    )

    try:
        await asyncio.wait_for(
            completed.wait(), timeout=2
        )

        assert len(attempts) >= 3

    finally:
        task.cancel()

        await asyncio.gather(
            task, return_exceptions=True
        )

    assert task.done()
