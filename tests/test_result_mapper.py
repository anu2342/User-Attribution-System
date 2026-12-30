
from types import SimpleNamespace

from app.models.response import (
    AttributionStatus,
    ProcessingStatus,
    UserAttributionResult,
)

from app.services.result_mapper import map_investigation_result


def test_unknown_investigation_maps_to_partial_result():
    request = SimpleNamespace(
        event_id="EVENT-001",
        host_id="HOST-001",
        file_path="/var/log/example.txt",
    )

    investigation_result = {
        "attribution_status": "UNKNOWN",
        "actor": None,
        "login_account": None,
        "session": None,
        "candidates": [],
        "evidence_ids": [],
        "limitations": ["No verified operation evidence found"],
    }

    result = map_investigation_result(
        request, "ATTR-001", investigation_result
    )

    assert isinstance(result, UserAttributionResult)
    assert result.attribution_status == AttributionStatus.UNKNOWN
    assert result.status == ProcessingStatus.PARTIAL
    assert result.actor is None


def test_verified_investigation_maps_actor():
    request = SimpleNamespace(
        event_id="EVENT-002",
        host_id="HOST-001",
        file_path="/var/log/example.txt",
    )

    investigation_result = {
        "attribution_status": "VERIFIED",
        "actor": {
            "principal_id": "1000",
            "username": "testuser",
            "domain": None,
            "account_type": "UNKNOWN",
            "evidence_ids": ["AUDIT-001"],
        },
        "login_account": None,
        "session": None,
        "candidates": [],
        "evidence_ids": ["AUDIT-001"],
        "limitations": [],
    }

    result = map_investigation_result(
        request, "ATTR-002", investigation_result
    )

    assert result.attribution_status == AttributionStatus.VERIFIED
    assert result.actor.principal_id == "1000"
    assert result.actor.account_type == "UNKNOWN"
    assert result.status == ProcessingStatus.COMPLETED


def test_process_evidence_maps_all_trust_validation_flags():
    request = SimpleNamespace(
        event_id="EVENT-003",
        host_id="HOST-001",
        file_path="/var/log/example.txt",
    )

    investigation_result = {
        "attribution_status": "VERIFIED",
        "actor": {
            "principal_id": "1000",
            "username": "testuser",
            "domain": None,
            "account_type": "UNKNOWN",
            "evidence_ids": ["AUDIT-003"],
        },
        "login_account": None,
        "session": None,
        "candidates": [],
        "process_evidence": [{
            "process_id": "1234",
            "process_name": "test-process",
            "evidence_id": "AUDIT-003",
            "integrity_verified": True,
            "digest_verified": True,
            "manifest_verified": True,
            "collector_registered": True,
            "signature_verified": True,
            "independent_source_trusted": True,
        }],
        "evidence_ids": ["AUDIT-003"],
        "limitations": [],
    }

    result = map_investigation_result(
        request, "ATTR-003", investigation_result
    )

    assert len(result.process_evidence) == 1
    evidence = result.process_evidence[0]
    assert evidence.integrity_verified is True
    assert evidence.digest_verified is True
    assert evidence.manifest_verified is True
    assert evidence.collector_registered is True
    assert evidence.signature_verified is True
    assert evidence.independent_source_trusted is True
