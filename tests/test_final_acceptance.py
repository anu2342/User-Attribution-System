
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from app.database.jobs import (
    initialize_database,
    create_or_get_job,
    DuplicateEventConflict,
)
from app.adapters.usn_journal import USNJournalParser
from app.services.attribution import determine_attribution
from tests.test_attribution import make_trusted_record


def test_duplicate_request_is_idempotent(tmp_path):
    db = tmp_path / "jobs.db"
    initialize_database(db)
    request = {"host_id": "H1", "event_id": "E1"}

    first = create_or_get_job("J1", request, db)
    second = create_or_get_job("J2", request, db)

    assert first == ("J1", "QUEUED", True)
    assert second == ("J1", "QUEUED", False)


def test_duplicate_conflict(tmp_path):
    db = tmp_path / "jobs.db"
    initialize_database(db)
    request = {"host_id": "H1", "event_id": "E1"}

    create_or_get_job("J1", request, db)

    with pytest.raises(DuplicateEventConflict):
        create_or_get_job(
            "J2", {**request, "file_path": "/other"}, db
        )


def test_same_event_on_different_hosts(tmp_path):
    db = tmp_path / "jobs.db"
    initialize_database(db)

    for host in ("H1", "H2"):
        result = create_or_get_job(
            host, {"host_id": host, "event_id": "E1"}, db
        )
        assert result[2] is True


def test_concurrent_duplicate_requests(tmp_path):
    db = tmp_path / "jobs.db"
    initialize_database(db)

    def submit(index):
        return create_or_get_job(
            str(index),
            {"host_id": "H1", "event_id": "E1"},
            db,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(submit, range(16)))

    assert sum(result[2] for result in results) == 1
    assert len({result[0] for result in results}) == 1


@pytest.mark.parametrize("reason,expected", [
    ("File create", "CREATED"),
    ("File delete", "DELETED"),
    ("Data overwrite", "MODIFIED"),
    ("Basic info change", "METADATA_CHANGED"),
    ("Rename old name", "RENAME_OLD_NAME"),
    ("Rename new name", "RENAME_NEW_NAME"),
])
def test_usn_operation_classification(reason, expected):
    assert expected in USNJournalParser.classify_reasons([reason])


def make_usn():
    return {
        "usn": "100",
        "filename": "test.txt",
        "reason_code": "0x2",
        "reason": "Data overwrite",
        "timestamp": "2026-12-16T10:00:00+00:00",
        "raw_event_data":
            "100,test.txt,unused,0x2,Data overwrite,16-12-2026 10:00:00",
    }


def test_usn_signed_fields():
    assert USNJournalParser.validate_signed_fields(
        make_usn()
    ) == ["MODIFIED"]


@pytest.mark.parametrize("field,value", [
    ("filename", "forged.txt"),
    ("usn", "999"),
    ("reason_code", "0x999"),
    ("reason", "File delete"),
    ("timestamp", "2026-12-17T10:00:00+00:00"),
])
def test_usn_tampered_fields(field, value):
    item = make_usn()
    item[field] = value

    with pytest.raises(ValueError):
        USNJournalParser.validate_signed_fields(item)


@pytest.mark.parametrize("problem", ["boot", "future", "missing_boot"])
def test_invalid_session_correlation(problem):
    operation = make_trusted_record()
    operation.session_id = "SESSION-1"

    auth = make_trusted_record(
        evidence_id="AUTH-1",
        event_type="LOGON",
    )

    auth.session_id = operation.session_id
    auth.login_principal_id = "2000"
    auth.login_username = "admin"
    auth.timestamp = operation.timestamp - timedelta(seconds=1)

    if problem == "boot":
        auth.boot_id = "OTHER-BOOT"
    elif problem == "future":
        auth.timestamp = operation.timestamp + timedelta(seconds=1)
    else:
        operation.boot_id = None

    result = determine_attribution(
        [operation, auth], "MODIFIED"
    )

    assert result["actor"] is not None
    assert result["login_account"] is None
    assert result["session"] is None
