
import json
from pathlib import Path

import pytest

from app.adapters.windows import WindowsSecurityAdapter


def load_events():
    path = Path("tests/fixtures/windows_events.json")

    return json.loads(path.read_text(encoding="utf-8"))


def test_windows_event_normalization():

    adapter = WindowsSecurityAdapter(
        host_id="WINDOWS-HOST-001",
        boot_id="BOOT-001"
    )

    results = adapter.normalize(load_events())

    assert len(results) == 1

    record = results[0]

    assert record.host_id == "WINDOWS-HOST-001"
    assert record.principal_id == "S-1-5-21-1000"
    assert record.username == "testuser"
    assert record.event_type == "WRITE_ACCESS"
    assert record.session_id == "0x12345"
    assert record.login_username == "testuser"


def test_missing_logon_event():

    events = [
        {
            "event_id": "4663",
            "record_id": "6001",
            "timestamp": "2026-12-16T10:05:00Z",
            "subject_sid": "S-1-5-21-2000",
            "subject_username": "admin",
            "subject_domain": "TESTDOMAIN",
            "subject_logon_id": "0x999",
            "object_name": "C:\\Temp\\test.txt",
            "access_mask": "0x2"
        }
    ]

    adapter = WindowsSecurityAdapter("WINDOWS-HOST-001")

    results = adapter.normalize(events)

    assert len(results) == 1
    assert results[0].login_username is None
    assert results[0].login_principal_id is None
    assert results[0].coverage_gaps


def test_read_access_is_not_marked_as_modification():

    events = [
        {
            "event_id": "4663",
            "record_id": "6002",
            "timestamp": "2026-12-16T10:05:00Z",
            "subject_sid": "S-1-5-21-1000",
            "subject_username": "testuser",
            "subject_domain": "TESTDOMAIN",
            "subject_logon_id": "0x12345",
            "object_name": "C:\\Temp\\test.txt",
            "access_mask": "0x1"
        }
    ]

    adapter = WindowsSecurityAdapter("WINDOWS-HOST-001")

    results = adapter.normalize(events)

    assert len(results) == 1
    assert results[0].event_type is None


def test_invalid_timestamp():

    events = [
        {
            "event_id": "4663",
            "record_id": "6003",
            "timestamp": "2026-12-16T10:05:00",
            "subject_sid": "S-1-5-21-1000",
            "subject_logon_id": "0x12345",
            "access_mask": "0x2"
        }
    ]

    adapter = WindowsSecurityAdapter("ImportError")

    with pytest.raises(ValueError):
        adapter.normalize(events)

