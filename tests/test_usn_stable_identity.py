from datetime import datetime, timedelta, timezone

import pytest

from app.adapters.usn_journal import USNJournalParser


FILE_ID = "000000000000000000d70000000033f8"
PARENT_ID = "0000000000000000044100000001b8ec"
VOLUME = "12345678-1234-1234-1234-123456789abc"
JOURNAL = "0x01da92c0f4a3377f"


def make_item():
    return {
        "usn": "100",
        "filename": "old.txt",
        "reason_code": "0x00001000",
        "reason": "Rename: old name",
        "timestamp": "2027-01-02T10:00:00+00:00",
        "evidence_id": "USN-100",
        "raw_event_data": (
            f"100,old.txt,14,0x00001000,Rename: old name,"
            f"02-01-2027 10:00:00,0x20,Archive,"
            f"{FILE_ID},{PARENT_ID}"
        ),
        "collector_manifest": {
            "host_id": "HOST-WIN-001",
            "volume_id": VOLUME,
            "journal_id": JOURNAL,
            "file_reference_id": FILE_ID,
            "parent_reference_id": PARENT_ID,
        },
    }


def make_pair():
    old = USNJournalParser.validate_bound_identity(make_item())
    new = {
        **old,
        "filename": "new.txt",
        "usn": 101,
        "evidence_id": "USN-101",
        "operations": ["RENAME_NEW_NAME"],
        "timestamp": old["timestamp"] + timedelta(seconds=1),
    }
    return old, new


def test_bound_identity():
    record = USNJournalParser.validate_bound_identity(make_item())
    assert record["file_reference_id"] == FILE_ID
    assert record["parent_reference_id"] == PARENT_ID
    assert record["operations"] == ["RENAME_OLD_NAME"]


@pytest.mark.parametrize("field,value", [
    ("volume_id", "invalid"),
    ("journal_id", "invalid"),
    ("file_reference_id", "0" * 32),
    ("parent_reference_id", "1" * 32),
])
def test_invalid_manifest_identity(field, value):
    item = make_item()
    item["collector_manifest"][field] = value

    with pytest.raises(ValueError):
        USNJournalParser.validate_bound_identity(item)


def test_valid_rename_pair():
    old, new = make_pair()
    pairs = USNJournalParser.pair_rename_records([new, old])

    assert len(pairs) == 1
    assert pairs[0]["evidence_ids"] == ["USN-100", "USN-101"]


@pytest.mark.parametrize("field,value", [
    ("host_id", "OTHER-HOST"),
    ("volume_id", "OTHER-VOLUME"),
    ("journal_id", "OTHER-JOURNAL"),
    ("file_reference_id", "OTHER-FILE"),
    ("filename", "old.txt"),
    ("usn", 100),
    ("timestamp", datetime(2027, 1, 2, 10, 0, 30,
                           tzinfo=timezone.utc)),
])
def test_invalid_rename_pair(field, value):
    old, new = make_pair()
    new[field] = value

    assert USNJournalParser.pair_rename_records([old, new]) == []


def test_missing_old_name():
    _, new = make_pair()
    assert USNJournalParser.pair_rename_records([new]) == []


def test_duplicate_close_record():
    old, new = make_pair()
    close = {**new, "usn": 102, "evidence_id": "USN-102"}

    assert len(
        USNJournalParser.pair_rename_records([old, new, close])
    ) == 1


@pytest.mark.parametrize("reason,expected", [
    ("Rename: old name", "RENAME_OLD_NAME"),
    ("Rename: new name", "RENAME_NEW_NAME"),
    ("File create", "CREATED"),
    ("Data extend", "MODIFIED"),
    ("Basic info change", "METADATA_CHANGED"),
])
def test_live_reason_formats(reason, expected):
    assert expected in USNJournalParser.classify_reasons([reason])


@pytest.mark.parametrize("start,end,valid", [
    (0, 100000000000000, True),
    (-1, 100000000000000, False),
    (0, 0, False),
    (100000000000000, 100000000000001, False),
    (None, 100000000000000, False),
    (0, None, False),
    ("0", 100000000000000, False),
    (False, 100000000000000, False),
])
def test_v2_signed_capture_boundaries(start, end, valid):
    item = make_item()
    item["collector_manifest"].update({
        "collector_id": "UAS-USN-COLLECTOR-V2",
        "capture_start_usn": start,
        "capture_end_usn": end,
    })

    if valid:
        USNJournalParser.validate_bound_identity(item)
    else:
        with pytest.raises(ValueError):
            USNJournalParser.validate_bound_identity(item)


def test_v2_missing_capture_boundaries_rejected():
    item = make_item()
    item["collector_manifest"]["collector_id"] = (
        "UAS-USN-COLLECTOR-V2"
    )

    with pytest.raises(ValueError):
        USNJournalParser.validate_bound_identity(item)
