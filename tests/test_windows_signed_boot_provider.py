import hashlib
import json
from types import SimpleNamespace

import pytest

from app.config import settings
from app.evidence.windows_provider import WindowsEvidenceProvider
from app.security.collector_trust import CollectorTrustRegistry
from app.security.evidence_signing import EvidenceSigningService


BOOT = "2026-12-16T08:00:00+00:00"
OTHER_BOOT = "2026-12-16T09:00:00+00:00"


def make_provider(tmp_path, access_boot, deletion_boot, tamper=False):
    private, public = EvidenceSigningService.generate_key_pair()

    registry = CollectorTrustRegistry(
        approved_fingerprint=EvidenceSigningService.fingerprint(public)
    )

    registry.register_collector(
        collector_id=settings.collector_id,
        host_id="HOST-WIN-001",
        public_key_pem=public,
    )

    service = SimpleNamespace(
        collector_registry=registry,
        signed_manifests={},
        public_key_pem=public,
    )

    provider = WindowsEvidenceProvider(
        host_id="HOST-WIN-001",
        security_service=service,
    )

    events = []

    for event_id, record_id, timestamp, boot in [
        ("4663", "5001", "2026-12-16T10:00:00+00:00", access_boot),
        ("4660", "5002", "2026-12-16T10:00:01+00:00", deletion_boot),
    ]:
        raw = f"""
<Event>
<System>
<Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>{event_id}</EventID>
<EventRecordID>{record_id}</EventRecordID>
<TimeCreated SystemTime="{timestamp}"/>
<Channel>Security</Channel>
<Computer>HOST-WIN-001</Computer>
<Version>0</Version>
</System>
<EventData>
<Data Name="SubjectUserSid">S-1-5-21-1000</Data>
<Data Name="SubjectUserName">testuser</Data>
<Data Name="SubjectDomainName">TEST</Data>
<Data Name="SubjectLogonId">0x12345</Data>
<Data Name="ProcessId">0x200</Data>
<Data Name="HandleId">0x100</Data>
<Data Name="ObjectType">File</Data>
<Data Name="ObjectName">C:\\Temp\\test.txt</Data>
<Data Name="AccessMask">0x10000</Data>
</EventData>
</Event>
"""

        manifest = EvidenceSigningService.create_manifest(
            evidence_id=f"WIN-{record_id}",
            source="WINDOWS_SECURITY",
            native_record_id=record_id,
            host_id="HOST-WIN-001",
            timestamp=timestamp,
            digest=hashlib.sha256(raw.encode()).hexdigest(),
            provenance="Windows Security Event Log collected by UASCollector",
            collector_id=settings.collector_id,
        )

        if boot:
            manifest["boot_started_at"] = boot
            manifest["boot_identity_source"] = (
                "Win32_OperatingSystem.LastBootUpTime"
            )

        signed = EvidenceSigningService.sign_manifest(
            manifest, private
        )

        events.append({
            "raw_xml": raw,
            "collector_manifest": signed.manifest,
            "collector_signature": signed.signature,
            "collector_algorithm": signed.algorithm,
            "collector_id": settings.collector_id,
            "collection_key_id": settings.collection_key_id,
        })

    if tamper:
        events[1]["collector_manifest"]["boot_started_at"] = OTHER_BOOT

    provider.output_path = tmp_path / "collector_output.json"
    provider.output_path.write_text(json.dumps(events))

    return provider


def test_verified_same_boot_deletion(tmp_path):
    provider = make_provider(tmp_path, BOOT, BOOT)
    record = provider._load_records()[0]

    assert record.event_type == "DELETED"
    assert record.operation_successful is True
    assert record.verified_supporting_evidence_ids == ["WIN-5002"]
    assert record.operation_timestamp.isoformat() == (
        "2026-12-16T10:00:01+00:00"
    )


@pytest.mark.parametrize("first,second", [
    (BOOT, OTHER_BOOT),
    (BOOT, None),
    (None, BOOT),
    (None, None),
])
def test_unverified_boot_never_promotes_deletion(
    tmp_path, first, second
):
    provider = make_provider(tmp_path, first, second)

    assert not any(
        record.operation_successful
        for record in provider._load_records()
    )


def test_tampered_signed_boot_rejected(tmp_path):
    provider = make_provider(
        tmp_path, BOOT, BOOT, tamper=True
    )

    with pytest.raises(RuntimeError):
        provider._load_records()


def test_future_boot_rejected(tmp_path):
    future = "2026-12-17T08:00:00+00:00"
    provider = make_provider(tmp_path, future, future)

    with pytest.raises(RuntimeError):
        provider._load_records()


@pytest.mark.parametrize("scenario", [
    "verified",
    "missing_boot",
    "outside_window",
    "wrong_path",
    "cross_boot",
])
def test_signed_deletion_http_api(
    tmp_path, monkeypatch, scenario
):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.api import routes
    from app.database import jobs
    from app.security import auth
    from app.workers import worker
    from app.services import investigation

    access_boot = BOOT
    deletion_boot = BOOT

    if scenario == "missing_boot":
        access_boot = deletion_boot = None
    elif scenario == "cross_boot":
        deletion_boot = OTHER_BOOT

    provider = make_provider(
        tmp_path, access_boot, deletion_boot
    )

    db = tmp_path / "signed-acceptance.db"
    jobs.initialize_database(db)

    monkeypatch.setattr(
        investigation, "USN_EVIDENCE_PATH",
        tmp_path / "missing-usn.json"
    )

    async def run_signed_investigation(request):
        return await investigation.investigate_event(
            request,
            provider,
            provider.security_service,
        )

    monkeypatch.setattr(
        worker, "run_investigation",
        run_signed_investigation
    )

    monkeypatch.setattr(auth, "API_KEY", "local-test-key")
    monkeypatch.setattr(
        auth, "ALLOWED_HOSTS", {"HOST-WIN-001"}
    )

    monkeypatch.setattr(
        routes, "create_or_get_job",
        lambda job, data:
            jobs.create_or_get_job(job, data, db)
    )

    monkeypatch.setattr(
        routes, "get_job",
        lambda job: jobs.get_job(job, db)
    )

    monkeypatch.setattr(
        worker, "finish_leased_job",
        lambda job, token, status, **kwargs: __import__(
            "app.database.jobs",
            fromlist=["finish_leased_job"]
        ).finish_leased_job(
            job, token, status,
            db_path=db, **kwargs
        ),
    )

    monkeypatch.setattr(
        worker, "claim_leased_job",
        lambda job: __import__(
            "app.database.jobs",
            fromlist=["claim_leased_job"]
        ).claim_leased_job(job, db),
    )

    payload = {
        "schema_version": "1.0",
        "event_id": f"SIGNED-DELETE-{scenario}",
        "host_id": "HOST-WIN-001",
        "os": "WINDOWS",
        "detected_at": "2026-12-16T10:00:01Z",
        "event_type": "DELETED",
        "file_path": r"C:\Temp\test.txt",
        "previous_path": None,
        "file_identity": None,
        "change_window": {
            "start_at": "2026-12-16T10:00:00Z",
            "end_at": "2026-12-16T10:00:02Z",
        },
        "evidence_refs": [],
        "process_attribution_id": None,
    }

    if scenario == "outside_window":
        payload["change_window"]["end_at"] = (
            "2026-12-16T10:00:00Z"
        )
        payload["evidence_refs"] = [{
            "evidence_id": "WIN-5001",
            "kind": "OS_AUDIT",
        }]

    if scenario == "wrong_path":
        payload["file_path"] = r"C:\Temp\unrelated.txt"

    headers = {"X-API-Key": "local-test-key"}
    url = "/v1/user-attributions"

    with TestClient(app) as client:
        response = client.post(
            url, json=payload, headers=headers
        )

        assert response.status_code == 202

        job = response.json()["attribution_id"]

        response = client.get(
            f"{url}/{job}", headers=headers
        )

        assert response.status_code == 200

        body = response.json()
        assert body["status"] == "PARTIAL"

        result = body["result"]

        if scenario == "verified":
            assert result["attribution_status"] == "VERIFIED"
            assert result["actor"]["username"] == "testuser"
            assert result["actor"]["principal_id"] == "S-1-5-21-1000"
            assert result["independent_source_trusted"] is True

            assert set(result["actor"]["evidence_ids"]) == {
                "WIN-5001", "WIN-5002"
            }

            assert {"WIN-5001", "WIN-5002"} <= set(
                result["evidence_ids"]
            )

            assert result["login_account"] is None
            assert result["session"] is None

        else:
            assert result["attribution_status"] == "UNKNOWN"
            assert result["actor"] is None
            assert result["independent_source_trusted"] is False
