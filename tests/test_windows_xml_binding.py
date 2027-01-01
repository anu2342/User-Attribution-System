
import pytest

from app.evidence.windows_provider import WindowsEvidenceProvider


RAW_XML = r"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>4663</EventID>
<EventRecordID>5002</EventRecordID>
<TimeCreated SystemTime="2026-12-16T10:05:00Z"/>
<Channel>Security</Channel>
<Computer>HOST-WIN-001</Computer>
<Version>1</Version>
</System>
<EventData>
<Data Name="SubjectUserSid">S-1-5-21-1000</Data>
<Data Name="SubjectUserName">testuser</Data>
<Data Name="SubjectLogonId">0x12345</Data>
<Data Name="ObjectName">C:\Temp\original.txt</Data>
<Data Name="AccessMask">0x2</Data>
<Data Name="HandleId">0x100</Data>
<Data Name="ProcessId">0x200</Data>
</EventData>
</Event>
"""


@pytest.mark.parametrize("field,forged,expected", [
    ("subject_sid", "S-1-5-21-9999", "S-1-5-21-1000"),
    ("subject_username", "attacker", "testuser"),
    ("subject_logon_id", "0x999", "0x12345"),
    ("object_name", r"C:\Temp\forged.txt", r"C:\Temp\original.txt"),
    ("access_mask", "0x10000", "0x2"),
    ("handle_id", "0x999", "0x100"),
    ("process_id", "0x999", "0x200"),
    ("event_id", "4660", "4663"),
    ("record_id", "9999", "5002"),
])
def test_unsigned_fields_cannot_override_xml(field, forged, expected):
    event = {"raw_xml": RAW_XML, field: forged}
    result = WindowsEvidenceProvider._bind_xml_fields(event)
    assert result[field] == expected


@pytest.mark.parametrize("raw", [
    "",
    "<Event/>",
    RAW_XML.replace("Security</Channel>", "Application</Channel>"),
    RAW_XML.replace(
        "Microsoft-Windows-Security-Auditing", "UnknownProvider"
    ),
    RAW_XML.replace(
        "</EventData>",
        '<Data Name="SubjectUserSid">forged</Data></EventData>'
    ),
])
def test_invalid_xml_rejected(raw):
    with pytest.raises(ValueError):
        WindowsEvidenceProvider._bind_xml_fields({"raw_xml": raw})
