import hashlib
import copy
import json
from types import SimpleNamespace

import pytest

from app.models.request import UserAttributionRequest
from app.security.collector_trust import CollectorTrustRegistry
from app.security.evidence_signing import EvidenceSigningService
from app.services.evidence_validation import EvidenceValidator
from app.services import investigation
from tests.test_usn_stable_identity import (
    make_item, FILE_ID, VOLUME
)


@pytest.mark.parametrize("scenario", [
    "valid",
    "historical_only",
    "historical_split",
    "overlapping_capture",
    "tampered_archive",
    "conflicting_signed_record",
    "tampered_identity",
    "invalid_signature",
    "cross_volume",
    "cross_journal",
    "wrong_host",
    "ambiguous",
    "wrong_digest",
    "revoked_collector",
    "malformed_filename",
    "intervening_rename",
    "wrong_requested_object",
    "missing_capture_boundaries",
    "outside_capture_boundaries",
])
@pytest.mark.asyncio
async def test_signed_usn_investigation(
    tmp_path, monkeypatch, scenario
):
    private, public = EvidenceSigningService.generate_key_pair()
    collector_id = "UAS-USN-COLLECTOR-V2"

    registry = CollectorTrustRegistry(
        approved_fingerprint=EvidenceSigningService.fingerprint(public)
    )

    registry.register_collector(
        collector_id=collector_id,
        host_id="HOST-WIN-001",
        public_key_pem=public,
    )

    service = SimpleNamespace(
        collector_registry=registry,
        signed_manifests={},
        public_key_pem=public,
    )

    def signed_item(usn, filename, reason, mask):
        item = make_item()
        item.update({
            "usn": str(usn),
            "filename": filename,
            "reason": reason,
            "reason_code": mask,
            "evidence_id": f"USN-{usn}",
            "collector_id": collector_id,
        })

        row = item["raw_event_data"].split(",")
        row[0] = str(usn)
        row[1] = filename
        row[3] = mask
        row[4] = reason
        item["raw_event_data"] = ",".join(row)

        item["digest"] = hashlib.sha256(
            item["raw_event_data"].encode()
        ).hexdigest()

        identity = item["collector_manifest"]

        manifest = EvidenceSigningService.create_manifest(
            evidence_id=item["evidence_id"],
            source="WINDOWS_USN_JOURNAL",
            native_record_id=item["usn"],
            host_id="HOST-WIN-001",
            timestamp=item["timestamp"],
            digest=item["digest"],
            provenance="Signed USN integration test",
            collector_id=collector_id,
        )

        manifest.update(identity)
        manifest["capture_start_usn"] = 0
        manifest["capture_end_usn"] = 1000
        item["collector_manifest"] = manifest
        return item

    old = signed_item(
        100, "old.txt", "Rename: old name", "0x1000"
    )
    new = signed_item(
        101, "new.txt", "Rename: new name", "0x2000"
    )

    records = [old, new]

    if scenario == "cross_volume":
        new["collector_manifest"]["volume_id"] = (
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        )

    elif scenario == "cross_journal":
        new["collector_manifest"]["journal_id"] = (
            "0x0000000000000001"
        )

    elif scenario == "wrong_host":
        new["collector_manifest"]["host_id"] = "OTHER-HOST"

    elif scenario == "ambiguous":
        records.extend([
            signed_item(
                102, "old.txt", "Rename: old name", "0x1000"
            ),
            signed_item(
                103, "new.txt", "Rename: new name", "0x2000"
            ),
        ])

    if scenario == "intervening_rename":
        records.extend([
            signed_item(
                102, "intermediate.txt",
                "Rename: old name", "0x1000"
            ),
            signed_item(
                103, "another.txt",
                "Rename: new name", "0x2000"
            ),
        ])

    if scenario == "missing_capture_boundaries":
        new["collector_manifest"].pop("capture_end_usn")

    if scenario == "outside_capture_boundaries":
        new["collector_manifest"]["capture_end_usn"] = 101

    for item in records:
        signed = EvidenceSigningService.sign_manifest(
            item["collector_manifest"], private
        )
        item["collector_signature"] = signed.signature
        item["collector_algorithm"] = signed.algorithm

    if scenario == "tampered_identity":
        new["collector_manifest"]["file_reference_id"] = "1" * 32

    elif scenario == "invalid_signature":
        new["collector_signature"] = "invalid-signature"

    elif scenario == "wrong_digest":
        new["digest"] = "0" * 64

    elif scenario == "revoked_collector":
        registry.revoke_collector(collector_id)

    if scenario == "malformed_filename":
        new["filename"] = 12345

    path = tmp_path / "signed_usn.json"
    path.write_text(json.dumps(records))

    def write_archive(items):
        directory = tmp_path / "archive"
        directory.mkdir(exist_ok=True)

        payload = json.dumps(items).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        destination = directory / f"usn-{digest}.json"
        destination.write_bytes(payload)
        return destination

    if scenario == "historical_only":
        write_archive(records)
        path.unlink()

    elif scenario == "historical_split":
        write_archive([old])
        path.write_text(json.dumps([new]))

    elif scenario == "overlapping_capture":
        duplicate = copy.deepcopy(old)
        duplicate["collector_manifest"]["capture_end_usn"] = 2000

        signed = EvidenceSigningService.sign_manifest(
            duplicate["collector_manifest"], private
        )

        duplicate["collector_signature"] = signed.signature
        duplicate["collector_algorithm"] = signed.algorithm

        write_archive([duplicate, new])

    elif scenario == "tampered_archive":
        archived = write_archive(records)
        archived.write_text("[]")
        path.unlink()

    elif scenario == "conflicting_signed_record":
        conflicting = signed_item(
            100, "different.txt", "Rename: old name", "0x1000"
        )

        signed = EvidenceSigningService.sign_manifest(
            conflicting["collector_manifest"], private
        )

        conflicting["collector_signature"] = signed.signature
        conflicting["collector_algorithm"] = signed.algorithm

        write_archive([conflicting])


    monkeypatch.setattr(
        investigation, "USN_EVIDENCE_PATH", path
    )

    request = UserAttributionRequest.model_validate({
        "schema_version": "1.0",
        "event_id": "USN-RENAME-TEST",
        "host_id": "HOST-WIN-001",
        "os": "WINDOWS",
        "detected_at": "2027-01-02T10:00:00Z",
        "event_type": "RENAMED",
        "file_path": r"C:\UAS_Demo\new.txt",
        "previous_path": r"C:\UAS_Demo\old.txt",
        "file_identity": {
            "volume_id": VOLUME,
            "object_id": FILE_ID,
        },
        "change_window": {
            "start_at": "2027-01-02T09:59:55Z",
            "end_at": "2027-01-02T10:00:05Z",
        },
        "evidence_refs": [],
        "process_attribution_id": None,
    })

    if scenario == "wrong_requested_object":
        request.file_identity.object_id = "f" * 32

    class EmptyProvider:
        async def query(self, **kwargs):
            return []

    result = await investigation.investigate_event(
        request, EmptyProvider(), service
    )

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None
    assert result["independent_source_trusted"] is False

    if scenario in {
        "valid",
        "historical_only",
        "historical_split",
        "overlapping_capture",
    }:
        assert set(result["evidence_ids"]) == {
            "USN-100", "USN-101"
        }
    else:
        assert result["evidence_ids"] == []
