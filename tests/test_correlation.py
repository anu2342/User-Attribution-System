
from datetime import datetime, timezone

from app.evidence.provider import NormalizedEvidenceRecord

from app.services.correlation import (
    correlate_evidence,
    filter_matching_evidence,
    identify_actor_candidates,
)


def create_record(principal_id, evidence_id):
    return NormalizedEvidenceRecord(
        evidence_id=evidence_id,
        source="LINUX_AUDIT",
        native_record_id=evidence_id,
        timestamp=datetime(
            2026, 12, 17, 10, 30,
            tzinfo=timezone.utc
        ),
        host_id="HOST-001",
        boot_id="BOOT-001",
        digest="TEST-DIGEST",
        provenance="Synthetic test fixture",
        coverage_gaps=[],
        file_path="/tmp/test.txt",
        event_type="MODIFIED",
        operation_successful=True,
        principal_id=principal_id,
        username=None,
        domain=None,
        account_type="UNKNOWN",
        login_principal_id=None,
        login_username=None,
        session_id=None,
        session_type=None,
    )


def test_match_correct_operation():
    record = create_record("1000", "EVD-001")

    matches = filter_matching_evidence(
        records=[record],
        host_id="HOST-001",
        start_at=datetime(
            2026, 12, 17, 10, 29,
            tzinfo=timezone.utc
        ),
        end_at=datetime(
            2026, 12, 17, 10, 31,
            tzinfo=timezone.utc
        ),
        file_path="/tmp/test.txt",
        event_type="MODIFIED",
    )

    assert len(matches) == 1


def test_wrong_path_is_rejected():
    record = create_record("1000", "EVD-001")

    matches = filter_matching_evidence(
        records=[record],
        host_id="HOST-001",
        start_at=datetime(
            2026, 12, 17, 10, 29,
            tzinfo=timezone.utc
        ),
        end_at=datetime(
            2026, 12, 17, 10, 31,
            tzinfo=timezone.utc
        ),
        file_path="/tmp/other.txt",
        event_type="MODIFIED",
    )

    assert matches == []


def test_multiple_actors_are_detected():
    records = [
        create_record("1000", "EVD-001"),
        create_record("1001", "EVD-002"),
    ]

    candidates = identify_actor_candidates(records)

    assert len(candidates) == 2
    assert "1000" in candidates
    assert "1001" in candidates


def test_missing_actor_is_not_candidate():
    record = create_record(None, "EVD-001")

    candidates = identify_actor_candidates([record])

    assert candidates == {}



def test_correlation_preserves_different_event_types_for_same_audit_event():
    created = create_record("1000", "LINUX-1798539644.503:896")
    modified = create_record("1000", "LINUX-1798539644.503:896")
    created.event_type = "CREATED"
    modified.event_type = "MODIFIED"

    correlated = correlate_evidence([created, modified])

    assert len(correlated) == 2
    assert {record.event_type for record in correlated} == {
        "CREATED",
        "MODIFIED",
    }
