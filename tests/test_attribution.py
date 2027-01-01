from datetime import datetime, timezone

from app.evidence.fixtures import create_sample_evidence
from app.evidence.provider import NormalizedEvidenceRecord
from app.services.attribution import determine_attribution


def make_trusted_record(
    evidence_id="EVD-TEST-001",
    principal_id="1000",
    username="testuser",
    event_type="MODIFIED",
):
    record = NormalizedEvidenceRecord(
        evidence_id=evidence_id,
        source="WINDOWS_SECURITY",
        native_record_id="NATIVE-001",
        timestamp=datetime.now(timezone.utc),
        host_id="HOST-001",
        boot_id="BOOT-001",
        digest=None,
        provenance="Verified operating system security record",
        integrity_verified=True,
        file_path="/tmp/test.txt",
        event_type=event_type,
        operation_successful=True,
        principal_id=principal_id,
        username=username,
        account_type="HUMAN_ACCOUNT",
        coverage_gaps=[],
    )
    record.independent_source_trusted = True
    return record


def test_no_matching_successful_operation():
    result = determine_attribution([], "MODIFIED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


def test_synthetic_evidence_is_not_verified():
    records = create_sample_evidence()

    result = determine_attribution(records, "MODIFIED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


def test_multiple_actors_are_ambiguous():
    records = [
        make_trusted_record("EVD-001", "1000", "user1"),
        make_trusted_record("EVD-002", "1001", "user2"),
    ]

    result = determine_attribution(records, "MODIFIED")

    assert result["attribution_status"] == "AMBIGUOUS"
    assert result["actor"] is None


def test_trusted_operation_identifies_actor():
    records = [make_trusted_record()]

    result = determine_attribution(records, "MODIFIED")

    assert result["attribution_status"] == "VERIFIED"
    assert result["actor"]["principal_id"] == "1000"


def test_login_account_is_separate():
    records = [make_trusted_record()]

    records[0].login_principal_id = "2000"
    records[0].login_username = "admin"
    records[0].session_id = "SESSION-001"
    records[0].session_type = "SSH"

    result = determine_attribution(records, "MODIFIED")

    assert result["attribution_status"] == "VERIFIED"
    assert result["actor"]["principal_id"] == "1000"
    assert result["login_account"]["principal_id"] == "2000"


def test_missing_actor_identity_is_unknown():
    records = [
        make_trusted_record(
            principal_id=None,
            username=None,
        )
    ]

    result = determine_attribution(records, "MODIFIED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


def test_unvalidated_windows_evidence_is_not_trusted():
    record = make_trusted_record()
    record.provenance = "Parsed Windows Security Event"
    record.integrity_verified = False
    record.independent_source_trusted = False

    result = determine_attribution([record], "MODIFIED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


def test_linux_audit_is_excluded_even_when_trust_flags_are_true():
    record = make_trusted_record()
    record.source = "LINUX_AUDIT"
    record.provenance = "Parsed Linux Audit log"
    record.integrity_verified = True
    record.independent_source_trusted = True
    record.operation_successful = True

    result = determine_attribution([record], "MODIFIED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


def test_untrusted_linux_evidence_cannot_supply_login_session():
    operation = make_trusted_record()
    operation.session_id = "SESSION-001"

    linux_auth = make_trusted_record(
        evidence_id="LINUX-AUTH-001",
    )
    linux_auth.source = "LINUX_AUDIT"
    linux_auth.event_type = "LOGON"
    linux_auth.login_principal_id = "2000"
    linux_auth.login_username = "admin"
    linux_auth.session_id = "SESSION-001"
    linux_auth.session_type = "SSH"
    linux_auth.independent_source_trusted = False

    result = determine_attribution(
        [operation, linux_auth],
        "MODIFIED",
    )

    assert result["attribution_status"] == "VERIFIED"
    assert result["actor"]["principal_id"] == "1000"
    assert result["login_account"] is None
    assert result["session"] is None
