import hashlib
import json

from app.evidence import usn_archive


def archive_batch(tmp_path, records):
    directory = tmp_path / "archive"
    directory.mkdir(exist_ok=True)

    payload = json.dumps(records).encode()
    digest = hashlib.sha256(payload).hexdigest()

    path = directory / f"usn-{digest}.json"
    path.write_bytes(payload)
    return path


def test_historical_evidence_without_latest(tmp_path):
    records = [{"evidence_id": "USN-100"}]
    archive_batch(tmp_path, records)

    result, limitations = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == records
    assert limitations == []


def test_latest_and_archive_duplicate(tmp_path):
    records = [{"evidence_id": "USN-100"}]
    archive_batch(tmp_path, records)

    latest = tmp_path / "latest.json"
    latest.write_text(json.dumps(records))

    result, limitations = usn_archive.load_usn_batches(latest)

    assert result == records
    assert limitations == []


def test_tampered_archive(tmp_path):
    path = archive_batch(
        tmp_path, [{"evidence_id": "USN-100"}]
    )

    path.write_text('[{"evidence_id":"TAMPERED"}]')

    result, limitations = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == []
    assert any("SHA-256 mismatch" in x for x in limitations)


def test_conflicting_versions_retained_for_validation(tmp_path):
    first = {"evidence_id": "USN-100", "digest": "first"}
    second = {"evidence_id": "USN-100", "digest": "second"}

    archive_batch(tmp_path, [first])
    archive_batch(tmp_path, [second])

    result, _ = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert len(result) == 2


def test_archive_file_limit(tmp_path, monkeypatch):
    archive_batch(tmp_path, [{"evidence_id": "USN-100"}])
    archive_batch(tmp_path, [{"evidence_id": "USN-101"}])

    monkeypatch.setattr(usn_archive, "MAX_ARCHIVE_FILES", 1)

    result, limitations = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == []
    assert any("file query limit" in x for x in limitations)


def test_archive_byte_limit(tmp_path, monkeypatch):
    archive_batch(tmp_path, [{"evidence_id": "USN-100"}])

    monkeypatch.setattr(usn_archive, "MAX_QUERY_BYTES", 8)

    result, limitations = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == []
    assert any("size limit" in x for x in limitations)


def test_archive_record_limit(tmp_path, monkeypatch):
    archive_batch(tmp_path, [
        {"evidence_id": "USN-100"},
        {"evidence_id": "USN-101"},
    ])

    monkeypatch.setattr(usn_archive, "MAX_QUERY_RECORDS", 1)

    result, limitations = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == []
    assert any("record limit" in x for x in limitations)


def test_archive_invalid_json(tmp_path):
    payload = b"invalid-json"
    directory = tmp_path / "archive"
    directory.mkdir()

    digest = hashlib.sha256(payload).hexdigest()

    (directory / f"usn-{digest}.json").write_bytes(payload)

    result, limitations = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == []
    assert limitations


def test_unrecognized_archive_filename_ignored(tmp_path):
    directory = tmp_path / "archive"
    directory.mkdir()

    (directory / "untrusted.json").write_text(
        '[{"evidence_id":"UNTRUSTED"}]'
    )

    result, _ = usn_archive.load_usn_batches(
        tmp_path / "latest.json"
    )

    assert result == []
