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


@pytest.mark.parametrize(
    "access_boot,deletion_boot,expected",
    [
        ("BOOT-A", "BOOT-A", True),
        ("BOOT-A", "BOOT-B", False),
        ("BOOT-A", None, False),
        (None, "BOOT-A", False),
        (None, None, True),
    ],
)
def test_deletion_boot_correlation(
    access_boot, deletion_boot, expected
):
    access, deletion = make_events()

    access["verified_boot_id"] = access_boot
    deletion["verified_boot_id"] = deletion_boot

    records = WindowsSecurityAdapter(
        host_id="HOST-WIN-001"
    ).normalize([access, deletion])

    matches = [
        record for record in records
        if record.event_type == "DELETED"
    ]

    assert bool(matches) == expected

    for record in matches:
        assert record.operation_successful is False
        assert record.independent_source_trusted is False


def test_adapter_does_not_trust_configured_boot():
    access, deletion = make_events()

    records = WindowsSecurityAdapter(
        host_id="HOST-WIN-001",
        boot_id="UNVERIFIED-BOOT",
    ).normalize([access, deletion])

    assert records[0].boot_id is None
    assert records[0].operation_successful is False


def test_signed_boot_identity_propagation():
    access, deletion = make_events()

    access["verified_boot_id"] = "BOOT-A"
    deletion["verified_boot_id"] = "BOOT-A"

    records = WindowsSecurityAdapter(
        host_id="HOST-WIN-001"
    ).normalize([access, deletion])

    assert records[0].boot_id == "BOOT-A"
    assert records[0].correlation_id == "WIN-5002"


def test_unsigned_boot_field_is_ignored():
    access, deletion = make_events()

    access["boot_started_at"] = "BOOT-A"
    deletion["boot_started_at"] = "BOOT-A"

    records = WindowsSecurityAdapter(
        host_id="HOST-WIN-001"
    ).normalize([access, deletion])

    assert records[0].boot_id is None
    assert records[0].operation_successful is False
