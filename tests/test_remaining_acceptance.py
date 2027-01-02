import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.models.request import ChangeWindow, UserAttributionRequest
from app.workers import worker


def request_data():
    return {
        "schema_version": "1.0",
        "event_id": "TIMEOUT-TEST",
        "host_id": "HOST-001",
        "os": "LINUX",
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "event_type": "MODIFIED",
        "file_path": "/tmp/uas-test.txt",
        "previous_path": None,
        "file_identity": None,
        "change_window": None,
        "evidence_refs": [],
        "process_attribution_id": None,
    }


@pytest.mark.asyncio
async def test_worker_timeout(monkeypatch):
    updates = []

    async def fixture_investigation(request):
        import asyncio
        return await asyncio.wait_for(
            worker.investigate_in_process(request),
            timeout=worker.JOB_TIMEOUT_SECONDS,
        )

    monkeypatch.setattr(
        worker, "run_investigation", fixture_investigation
    )

    async def slow_investigation(*args):
        await asyncio.sleep(10)

    monkeypatch.setattr(worker, "JOB_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(worker, "LinuxEvidenceSecurityService", lambda: None)
    monkeypatch.setattr(worker, "create_evidence_provider", lambda *args: None)
    monkeypatch.setattr(worker, "investigate_event", slow_investigation)
    monkeypatch.setattr(
        worker, "finish_leased_job",
        lambda job, token, status, **kwargs:
            updates.append((status, kwargs)) or True
    )

    def claim_for_timeout(job):
        updates.append(("RUNNING", {}))
        return "timeout-test-lease"

    monkeypatch.setattr(
        worker, "claim_leased_job", claim_for_timeout
    )

    await worker.process_attribution_job("TIMEOUT-JOB", request_data())

    assert updates[0][0] == "RUNNING"
    assert updates[-1][0] == "FAILED"
    assert "timed out" in updates[-1][1]["error_message"]


def test_excessive_window_rejected():
    now = datetime.now(timezone.utc)

    with pytest.raises(ValidationError):
        ChangeWindow(
            start_at=now,
            end_at=now + timedelta(hours=2),
        )


def test_bounded_window_accepted():
    now = datetime.now(timezone.utc)
    window = ChangeWindow(
        start_at=now,
        end_at=now + timedelta(hours=1),
    )
    assert window.start_at == now


def test_excessive_evidence_references_rejected():
    data = request_data()
    data["evidence_refs"] = [
        {"evidence_id": f"E-{i}", "kind": "OS_AUDIT"}
        for i in range(101)
    ]

    with pytest.raises(ValidationError):
        UserAttributionRequest.model_validate(data)
