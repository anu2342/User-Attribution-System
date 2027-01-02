from datetime import datetime, timezone

import pytest

from app.evidence.provider import NormalizedEvidenceRecord
from app.services.attribution import (
    determine_attribution,
    matches_windows_access_candidate,
)


def make_record(rights, **overrides):
    values = {
        "evidence_id": "WIN-TEST-001",
        "source": "WINDOWS_SECURITY",
        "native_record_id": "001",
        "timestamp": datetime.now(timezone.utc),
        "host_id": "HOST-WIN-001",
        "boot_id": "BOOT-001",
        "digest": "test-digest",
        "provenance": "Windows Security Event Log",
        "principal_id": "S-1-5-21-1000",
        "username": "testuser",
        "file_path": r"C:\\UAS_Demo\\test.txt",
        "observed_access_types": rights,
        "operation_successful": False,
        "integrity_verified": True,
        "independent_source_trusted": True,
    }

    values.update(overrides)
    return NormalizedEvidenceRecord(**values)


@pytest.mark.parametrize(
    "operation,rights",
    [
        ("CREATED", ["WRITE_DATA"]),
        ("CREATED", ["APPEND_DATA"]),
        ("MODIFIED", ["WRITE_DATA"]),
        ("MODIFIED", ["APPEND_DATA"]),
        ("METADATA_CHANGED", ["WRITE_ATTRIBUTES"]),
        ("METADATA_CHANGED", ["WRITE_EXTENDED_ATTRIBUTES"]),
        ("METADATA_CHANGED", ["WRITE_DAC"]),
        ("METADATA_CHANGED", ["WRITE_OWNER"]),
        ("RENAMED", ["DELETE_ACCESS"]),
    ],
)
def test_candidate_never_becomes_verified(operation, rights):
    record = make_record(rights)

    assert matches_windows_access_candidate(record, operation)

    result = determine_attribution([record], operation)

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None
    assert result["login_account"] is None
    assert result["session"] is None
    assert len(result["candidates"]) == 1
    assert result["candidates"][0]["actor"]["username"] == "testuser"


@pytest.mark.parametrize(
    "operation,rights",
    [
        ("CREATED", ["DELETE_ACCESS"]),
        ("MODIFIED", ["WRITE_ATTRIBUTES"]),
        ("RENAMED", ["WRITE_DATA"]),
        ("METADATA_CHANGED", ["DELETE_ACCESS"]),
        ("DELETED", ["DELETE_ACCESS"]),
        ("CREATED", []),
    ],
)
def test_unrelated_access_is_not_candidate(operation, rights):
    record = make_record(rights)
    assert not matches_windows_access_candidate(record, operation)


def test_usn_cannot_identify_actor():
    record = make_record(
        ["WRITE_DATA"],
        source="WINDOWS_USN_JOURNAL",
    )

    assert not matches_windows_access_candidate(record, "CREATED")


def test_deletion_cannot_be_reclassified_as_rename():
    record = make_record(
        ["DELETE_ACCESS"],
        event_type="DELETED",
    )

    assert not matches_windows_access_candidate(record, "RENAMED")


def test_multiple_candidates_do_not_produce_verified_actor():
    first = make_record(["WRITE_DATA"])

    second = make_record(
        ["WRITE_DATA"],
        evidence_id="WIN-TEST-002",
        principal_id="S-1-5-21-2000",
        username="otheruser",
    )

    result = determine_attribution(
        [first, second],
        "CREATED",
    )

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None
    assert len(result["candidates"]) == 2


def test_untrusted_candidate_never_becomes_verified():
    record = make_record(
        ["WRITE_DATA"],
        independent_source_trusted=False,
    )

    result = determine_attribution([record], "CREATED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None
