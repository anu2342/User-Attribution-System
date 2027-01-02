import json
import time
import statistics
from pathlib import Path
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.api import routes
from app.database import jobs
from app.security import auth
from app.workers import worker
from app.evidence.fixtures import (
    FixtureEvidenceProvider,
    create_sample_evidence,
)


@pytest.fixture
def api(monkeypatch, tmp_path):
    db = tmp_path / "acceptance.db"
    jobs.initialize_database(db)

    async def fixture_investigation(request):
        import asyncio
        return await asyncio.wait_for(
            worker.investigate_in_process(request),
            timeout=worker.JOB_TIMEOUT_SECONDS,
        )

    monkeypatch.setattr(
        worker, "run_investigation", fixture_investigation
    )

    monkeypatch.setattr(auth, "API_KEY", "local-test-key")
    monkeypatch.setattr(auth, "ALLOWED_HOSTS", {"HOST-001"})

    monkeypatch.setattr(
        routes, "create_or_get_job",
        lambda job, data: jobs.create_or_get_job(job, data, db)
    )
    monkeypatch.setattr(
        routes, "get_job",
        lambda job: jobs.get_job(job, db)
    )
    monkeypatch.setattr(
        worker, "finish_leased_job",
        lambda job, token, status, **kwargs: __import__(
            "app.database.jobs",
            fromlist=["finish_leased_job"]
        ).finish_leased_job(
            job, token, status,
            db_path=db, **kwargs
        ),
    )

    monkeypatch.setattr(
        worker, "claim_leased_job",
        lambda job: __import__(
            "app.database.jobs",
            fromlist=["claim_leased_job"]
        ).claim_leased_job(job, db),
    )
    monkeypatch.setattr(
        worker, "LinuxEvidenceSecurityService", lambda: None
    )
    monkeypatch.setattr(
        worker, "create_evidence_provider",
        lambda *args: FixtureEvidenceProvider(
            create_sample_evidence()
        )
    )

    client = TestClient(app)
    yield client
    client.close()


HEADERS = {"X-API-Key": "local-test-key"}
URL = "/v1/user-attributions"


def payload(event_id="HTTP-001"):
    return {
        "schema_version": "1.0",
        "event_id": event_id,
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


def test_http_create_and_retrieve(api):
    response = api.post(URL, json=payload(), headers=HEADERS)
    assert response.status_code == 202

    job = response.json()["attribution_id"]
    result = api.get(f"{URL}/{job}", headers=HEADERS)

    assert result.status_code == 200
    assert result.json()["status"] == "PARTIAL"
    assert result.json()["result"]["attribution_status"] == "UNKNOWN"
    assert result.json()["result"]["actor"] is None


def test_http_duplicate(api):
    data = payload()

    first = api.post(URL, json=data, headers=HEADERS)
    second = api.post(URL, json=data, headers=HEADERS)

    assert first.status_code == second.status_code == 202
    assert first.json()["attribution_id"] == second.json()["attribution_id"]


def test_http_conflicting_duplicate(api):
    data = payload()

    assert api.post(URL, json=data, headers=HEADERS).status_code == 202

    data["file_path"] = "/tmp/another.txt"

    assert api.post(URL, json=data, headers=HEADERS).status_code == 409


def test_http_missing_authentication(api):
    assert api.post(URL, json=payload()).status_code == 401


def test_http_invalid_authentication(api):
    response = api.post(
        URL, json=payload(),
        headers={"X-API-Key": "invalid"}
    )
    assert response.status_code == 401


def test_http_unauthorized_host(api):
    data = payload()
    data["host_id"] = "UNAUTHORIZED"

    assert api.post(URL, json=data, headers=HEADERS).status_code == 403


def test_http_invalid_request(api):
    data = payload()
    data["unexpected_field"] = True

    assert api.post(URL, json=data, headers=HEADERS).status_code == 422


def test_http_missing_job(api):
    assert api.get(f"{URL}/missing", headers=HEADERS).status_code == 404


def test_http_health(api):
    assert api.get("/health/live").status_code == 200
    assert api.get("/health/ready").status_code == 200


def test_http_performance(api):
    durations = []
    started = time.perf_counter()

    for index in range(100):
        start = time.perf_counter()

        response = api.post(
            URL,
            json=payload(f"BENCH-{index}"),
            headers=HEADERS,
        )
        assert response.status_code == 202

        job = response.json()["attribution_id"]
        result = api.get(f"{URL}/{job}", headers=HEADERS)

        assert result.status_code == 200
        assert result.json()["status"] == "PARTIAL"

        durations.append(
            (time.perf_counter() - start) * 1000
        )

    elapsed = time.perf_counter() - started

    report = {
        "cycles": len(durations),
        "http_requests": len(durations) * 2,
        "mean_ms": round(statistics.mean(durations), 3),
        "median_ms": round(statistics.median(durations), 3),
        "p95_ms": round(sorted(durations)[94], 3),
        "max_ms": round(max(durations), 3),
        "cycles_per_second": round(100 / elapsed, 3),
        "elapsed_seconds": round(elapsed, 3),
        "scope": "In-process HTTP API with synthetic evidence and temporary SQLite database",
    }

    Path("/tmp/uas-http-performance.json").write_text(
        json.dumps(report, indent=2)
    )

    print(json.dumps(report, indent=2))


def test_http_queue_overload(api, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_PENDING_JOBS", 1)

    async def hold_job(*args):
        return None

    monkeypatch.setattr(routes, "run_job", hold_job)

    original = payload("QUEUE-FIRST")

    first = api.post(
        URL, json=original, headers=HEADERS
    )

    assert first.status_code == 202

    duplicate = api.post(
        URL, json=original, headers=HEADERS
    )

    assert duplicate.status_code == 202

    assert (
        duplicate.json()["attribution_id"]
        == first.json()["attribution_id"]
    )

    overload = api.post(
        URL,
        json=payload("QUEUE-SECOND"),
        headers=HEADERS,
    )

    assert overload.status_code == 503
    assert overload.headers["Retry-After"] == "5"


def test_http_database_unavailable(api, monkeypatch):
    import importlib

    main = importlib.import_module("app.main")

    monkeypatch.setattr(
        main, "database_ready", lambda: False
    )

    assert api.get("/health/live").status_code == 200
    assert api.get("/health/ready").status_code == 503
