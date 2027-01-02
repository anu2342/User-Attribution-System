import hashlib
import json
from datetime import datetime, timezone

from app.evidence.usn_index import write_index, index_path
from app.evidence.usn_archive import load_usn_batches


def batch(root, day):
    directory = root / "archive"
    directory.mkdir(exist_ok=True)
    timestamp = f"2027-01-{day:02d}T10:00:00Z"

    records = [{
        "evidence_id": f"USN-{day}",
        "timestamp": timestamp,
        "collector_manifest": {"timestamp": timestamp},
    }]

    payload = json.dumps(records).encode()
    digest = hashlib.sha256(payload).hexdigest()
    path = directory / f"usn-{digest}.json"
    path.write_bytes(payload)
    assert write_index(path, payload)
    return path


def query(root):
    start = datetime(2027, 1, 2, 9, tzinfo=timezone.utc)
    end = datetime(2027, 1, 2, 11, tzinfo=timezone.utc)
    return load_usn_batches(root / "latest.json", start, end)


def test_time_selection(tmp_path):
    batch(tmp_path, 1)
    batch(tmp_path, 2)
    records, limitations = query(tmp_path)
    assert [x["evidence_id"] for x in records] == ["USN-2"]
    assert limitations


def test_missing_index_fallback(tmp_path):
    path = batch(tmp_path, 2)
    index_path(path).unlink()
    records, _ = query(tmp_path)
    assert len(records) == 1


def test_corrupt_index_fallback(tmp_path):
    path = batch(tmp_path, 2)
    index_path(path).write_text("invalid")
    records, limitations = query(tmp_path)
    assert len(records) == 1
    assert any("fallback" in x for x in limitations)


def test_archive_digest_preserved(tmp_path):
    path = batch(tmp_path, 2)
    path.write_bytes(path.read_bytes().replace(b"USN-2", b"USN-X"))
    records, limitations = query(tmp_path)
    assert records == []
    assert any("SHA-256 mismatch" in x for x in limitations)


def test_index_name_mismatch(tmp_path):
    path = batch(tmp_path, 2)
    index = index_path(path)
    data = json.loads(index.read_text())
    data["archive"] = "incorrect.json"
    index.write_text(json.dumps(data))
    records, limitations = query(tmp_path)
    assert len(records) == 1
    assert any("fallback" in x for x in limitations)


def test_query_limit_after_selection(tmp_path, monkeypatch):
    from app.evidence import usn_archive
    batch(tmp_path, 1)
    batch(tmp_path, 2)
    monkeypatch.setattr(usn_archive, "MAX_ARCHIVE_FILES", 1)
    records, _ = query(tmp_path)
    assert len(records) == 1
