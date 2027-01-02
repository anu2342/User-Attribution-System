import json
from types import SimpleNamespace

import pytest

from app.adapters import scheduled_usn as job


@pytest.fixture
def environment(tmp_path, monkeypatch):
    archive = tmp_path / "archive"
    archive.mkdir()

    for name, value in {
        "ROOT": tmp_path,
        "EVIDENCE": tmp_path,
        "ARCHIVE": archive,
        "LATEST": tmp_path / "latest.json",
        "CURSOR": tmp_path / "cursor.json",
        "STAGING": tmp_path / "pending.json",
        "LOCK": tmp_path / "collection.lock",
        "MIN_FREE_BYTES": 0,
    }.items():
        monkeypatch.setattr(job, name, value)

    identity = {
        "volume_id": "volume",
        "journal_id": "journal",
        "first_usn": 0,
        "next_usn": 200,
    }

    monkeypatch.setattr(
        job, "query_identity", lambda: identity.copy()
    )

    monkeypatch.setattr(
        job.shutil, "disk_usage",
        lambda _: SimpleNamespace(free=10**10),
    )

    record = {
        "collector_manifest": {
            "volume_id": "volume",
            "journal_id": "journal",
            "capture_start_usn": 100,
            "capture_end_usn": 210,
        }
    }

    payload = json.dumps([record]).encode()

    def capture(start, output_path=None):
        assert start == 100
        assert output_path == job.STAGING

        output_path.write_bytes(payload)

        return {
            "volume_id": "volume",
            "journal_id": "journal",
            "observed_next_usn": 210,
            "signed_records": 1,
        }

    monkeypatch.setattr(job, "capture_and_sign", capture)

    def verify(path):
        data = path.read_bytes()
        return data, json.loads(data)

    monkeypatch.setattr(job, "verify_batch", verify)

    job.save_cursor(identity, 100)

    return identity, payload


def cursor():
    return json.loads(
        job.CURSOR.read_text()
    )["next_usn"]


def test_successful_publication(environment):
    _, payload = environment

    job.main()

    assert cursor() == 200
    assert job.LATEST.read_bytes() == payload
    assert len(list(job.ARCHIVE.glob("*.json"))) == 1
    assert not job.STAGING.exists()


def test_capture_failure_preserves_cursor(
    environment, monkeypatch
):
    def fail(*args, **kwargs):
        job.STAGING.write_text("incomplete")
        raise RuntimeError("capture failed")

    monkeypatch.setattr(job, "capture_and_sign", fail)

    with pytest.raises(RuntimeError):
        job.main()

    assert cursor() == 100
    assert not job.LATEST.exists()
    assert not job.STAGING.exists()


def test_invalid_staging_preserves_latest(
    environment, monkeypatch
):
    job.LATEST.write_text("[]")

    original = job.verify_batch

    def verify(path):
        if path == job.STAGING:
            raise RuntimeError("invalid signature")
        return original(path)

    monkeypatch.setattr(job, "verify_batch", verify)

    with pytest.raises(RuntimeError):
        job.main()

    assert cursor() == 100
    assert job.LATEST.read_text() == "[]"


def test_archive_failure_preserves_cursor(
    environment, monkeypatch
):
    def fail(payload):
        raise RuntimeError("archive unavailable")

    monkeypatch.setattr(job, "archive_batch", fail)

    with pytest.raises(RuntimeError):
        job.main()

    assert cursor() == 100
    assert not job.LATEST.exists()


def test_cursor_failure_allows_safe_retry(
    environment, monkeypatch
):
    original = job.save_cursor

    def fail(*args):
        raise RuntimeError("cursor write failed")

    monkeypatch.setattr(job, "save_cursor", fail)

    with pytest.raises(RuntimeError):
        job.main()

    assert cursor() == 100
    assert job.LATEST.exists()
    assert len(list(job.ARCHIVE.glob("*.json"))) == 1

    monkeypatch.setattr(job, "save_cursor", original)

    job.main()

    assert cursor() == 200
    assert len(list(job.ARCHIVE.glob("*.json"))) == 1


def test_interrupted_staging_recovered(environment):
    job.STAGING.write_text("interrupted capture")

    job.main()

    assert cursor() == 200
    assert not job.STAGING.exists()


def test_journal_change_rejected(environment):
    identity, _ = environment
    identity["journal_id"] = "different"

    with pytest.raises(RuntimeError, match="changed"):
        job.main()

    assert cursor() == 100


def test_expired_cursor_rejected(environment):
    identity, _ = environment
    identity["first_usn"] = 150

    with pytest.raises(RuntimeError, match="expired"):
        job.main()

    assert cursor() == 100


def test_concurrent_collection_rejected(environment):
    with job.collection_lock():
        with pytest.raises(RuntimeError, match="active"):
            job.main()

    assert cursor() == 100


def test_empty_capture_preserves_cursor(
    environment, monkeypatch
):
    def capture(start, output_path=None):
        output_path.write_text("[]")

        return {
            "volume_id": "volume",
            "journal_id": "journal",
            "observed_next_usn": 210,
            "signed_records": 0,
        }

    monkeypatch.setattr(job, "capture_and_sign", capture)

    with pytest.raises(RuntimeError, match="Empty capture"):
        job.main()

    assert cursor() == 100
    assert not job.LATEST.exists()
