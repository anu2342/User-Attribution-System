import json
import pytest

from app.adapters.usn_journal import USNJournalParser
from app.adapters.windows import WindowsSecurityAdapter
from app.evidence.windows_provider import WindowsEvidenceProvider


def test_usn_quoted_filename(tmp_path):
    source = tmp_path / "usn.csv"
    source.write_text(
        '100,"report,final.txt",0,0x2,Data extend,01-01-2027 10:00:00\n',
        encoding="utf-8",
    )
    records = USNJournalParser.parse_file(
        str(source), "report,final.txt"
    )
    assert len(records) == 1
    assert USNJournalParser.validate_signed_fields(
        records[0]
    ) == ["MODIFIED"]


def test_windows_output_size_limit(tmp_path):
    provider = WindowsEvidenceProvider("HOST-001")
    provider.output_path = tmp_path / "collector.json"
    provider.MAX_OUTPUT_BYTES = 8
    provider.output_path.write_text("x" * 9)
    with pytest.raises(RuntimeError, match="size limit"):
        provider._load_records()


def test_windows_output_record_limit(tmp_path):
    provider = WindowsEvidenceProvider("HOST-001")
    provider.output_path = tmp_path / "collector.json"
    provider.MAX_OUTPUT_RECORDS = 1
    provider.output_path.write_text(json.dumps([{}, {}]))
    with pytest.raises(RuntimeError, match="record limit"):
        provider._load_records()


@pytest.mark.parametrize("logon_id,computer", [
    ("0x0", "HOST-001"),
    ("", "HOST-001"),
    ("0x123", "OTHER-HOST"),
])
def test_invalid_windows_login_correlation(logon_id, computer):
    adapter = WindowsSecurityAdapter("HOST-001")

    operation = {
        "event_id": "4663",
        "record_id": "100",
        "timestamp": "2027-01-01T10:00:00Z",
        "subject_sid": "S-1-5-21-1000",
        "subject_username": "user",
        "subject_logon_id": logon_id,
        "computer": "HOST-001",
        "object_name": "C:/test.txt",
        "access_mask": "0x2",
    }

    login = {
        "event_id": "4624",
        "record_id": "99",
        "timestamp": "2027-01-01T09:59:00Z",
        "target_sid": "S-1-5-21-1000",
        "target_username": "user",
        "target_logon_id": logon_id,
        "computer": computer,
    }

    records = adapter.normalize([operation, login])
    assert records[0].login_principal_id is None
    assert records[0].login_username is None
