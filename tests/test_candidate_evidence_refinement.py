from app.services.attribution import determine_attribution
from tests.test_windows_access_candidates import make_record


def test_candidate_login_evidence_traceability():
    record = make_record(
        ["WRITE_DATA"],
        login_principal_id="S-1-5-21-1000",
        login_username="testuser",
        login_evidence_id="WIN-LOGIN-001",
        session_id="0x123",
        session_type="WINDOWS_LOGON",
    )

    result = determine_attribution([record], "CREATED")
    candidate = result["candidates"][0]

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None

    assert "WIN-LOGIN-001" in candidate["login_account"]["evidence_ids"]
    assert "WIN-LOGIN-001" in candidate["session"]["evidence_ids"]
    assert "WIN-LOGIN-001" in candidate["evidence_ids"]
    assert "WIN-LOGIN-001" in result["evidence_ids"]

    assert "WIN-LOGIN-001" not in candidate["actor"]["evidence_ids"]


def test_conflicting_candidate_sessions():
    first = make_record(
        ["WRITE_DATA"],
        login_principal_id="S-1-5-21-1000",
        login_username="testuser",
        session_id="0x123",
    )

    second = make_record(
        ["WRITE_DATA"],
        evidence_id="WIN-TEST-002",
        login_principal_id="S-1-5-21-1000",
        login_username="testuser",
        session_id="0x456",
    )

    result = determine_attribution(
        [first, second], "CREATED"
    )

    candidate = result["candidates"][0]

    assert result["attribution_status"] == "UNKNOWN"
    assert candidate["login_account"] is None
    assert candidate["session"] is None

    assert any(
        "Conflicting login/session" in message
        for message in candidate["limitations"]
    )


def test_access_only_record_cannot_be_verified():
    record = make_record(
        ["WRITE_DATA"],
        event_type="WRITE_ACCESS",
        operation_successful=True,
    )

    result = determine_attribution([record], "MODIFIED")

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None
