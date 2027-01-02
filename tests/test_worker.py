from app.models.request import OperatingSystem, EventType
import pytest

from app.workers.worker import process_attribution_job
from app.database.jobs import initialize_database, create_job, get_job
from app.evidence.fixtures import create_sample_evidence, FixtureEvidenceProvider


@pytest.mark.asyncio
async def test_worker_processes_job(monkeypatch, tmp_path):
    db_path = tmp_path / "worker_test.db"

    import app.workers.worker as worker

    async def fixture_investigation(request):
        import asyncio
        return await asyncio.wait_for(
            worker.investigate_in_process(request),
            timeout=worker.JOB_TIMEOUT_SECONDS,
        )

    monkeypatch.setattr(
        worker, "run_investigation", fixture_investigation
    )

    monkeypatch.setattr(
        worker,
        "LinuxEvidenceSecurityService",
        lambda: None,
    )

    monkeypatch.setattr(
        worker,
        "create_evidence_provider",
        lambda request, security_service: FixtureEvidenceProvider(
            create_sample_evidence()
        ),
    )

    monkeypatch.setattr(
        worker, "finish_leased_job",
        lambda job, token, status, **kwargs: __import__(
            "app.database.jobs",
            fromlist=["finish_leased_job"]
        ).finish_leased_job(
            job, token, status,
            db_path=db_path, **kwargs
        ),
    )

    monkeypatch.setattr(
        worker, "claim_leased_job",
        lambda job: __import__(
            "app.database.jobs",
            fromlist=["claim_leased_job"]
        ).claim_leased_job(job, db_path),
    )

    initialize_database(db_path)

    evidence_records = create_sample_evidence()
    assert evidence_records, "Sample evidence list is empty"

    evidence = evidence_records[0]

    request_data = {
        "schema_version": "1.0",
        "event_id": "EVENT-101",
        "host_id": "HOST-001",
        "os": OperatingSystem.LINUX.value,
        "detected_at": evidence.timestamp.isoformat(),
        "event_type": EventType.MODIFIED.value,
        "file_path": "/var/log/example.txt",
        "previous_path": None,
        "file_identity": None,
        "change_window": None,
        "evidence_refs": [],
        "process_attribution_id": None,
    }

    create_job("JOB-101", request_data, db_path)
    await process_attribution_job("JOB-101", request_data)

    job = get_job("JOB-101", db_path)

    assert job is not None
    assert job["status"] == "PARTIAL"
    assert job["result"] is not None
    assert job["result"]["attribution_status"] == "UNKNOWN"
    assert job["result"]["actor"] is None


def update_with_test_db(
    attribution_id, status, result, error_message, db_path
):
    from app.database.jobs import update_job

    update_job(
        attribution_id, status, result, error_message, db_path
    )
