
import pytest

from app.adapters.windows import WindowsSecurityAdapter


def make_events():
    common = {
        "subject_sid": "S-1-5-21-1000",
        "subject_logon_id": "0x12345",
        "process_id": "0x200",
        "handle_id": "0x100",
        "computer": "HOST-WIN-001",
    }

    access = {
        **common,
        "event_id": "4663",
        "record_id": "5001",
        "timestamp": "2026-12-16T10:00:00Z",
        "object_name": r"C:\Temp\test.txt",
        "object_type": "File",
        "access_mask": "0x10000",
    }

    deletion = {
        **common,
        "event_id": "4660",
        "record_id": "5002",
        "timestamp": "2026-12-16T10:00:01Z",
    }

    return access, deletion


def normalize(events):
    return WindowsSecurityAdapter(
        host_id="HOST-WIN-001"
    ).normalize(events)


def test_matching_deletion():
    access, deletion = make_events()
    records = normalize([access, deletion])

    assert len(records) == 1
    assert records[0].event_type == "DELETED"
    assert records[0].file_path == access["object_name"]
    assert records[0].correlation_id == "WIN-5002"
    assert records[0].operation_successful is False
    assert records[0].independent_source_trusted is False


@pytest.mark.parametrize("field,value", [
    ("subject_sid", "S-1-5-21-9999"),
    ("subject_logon_id", "0x999"),
    ("process_id", "0x999"),
    ("handle_id", "0x999"),
    ("computer", "OTHER-HOST"),
    ("handle_id", None),
    ("timestamp", "2026-12-16T10:01:00Z"),
    ("timestamp", "2026-12-16T09:59:59Z"),
    ("record_id", "4999"),
])
def test_invalid_deletion_correlation(field, value):
    access, deletion = make_events()
    deletion[field] = value

    records = normalize([access, deletion])
    assert all(r.event_type != "DELETED" for r in records)


def test_missing_delete_access():
    access, deletion = make_events()
    access["access_mask"] = "0x2"

    records = normalize([access, deletion])
    assert all(r.event_type != "DELETED" for r in records)


def test_deletion_without_path_evidence():
    _, deletion = make_events()
    assert normalize([deletion]) == []


def test_conflicting_paths_rejected():
    access, deletion = make_events()

    conflicting = {
        **access,
        "record_id": "5000",
        "object_name": r"C:\Temp\other.txt",
    }

    records = normalize([access, conflicting, deletion])
    assert all(r.event_type != "DELETED" for r in records)
