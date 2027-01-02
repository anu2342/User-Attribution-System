
import json
import os
import re
import tempfile
from pathlib import Path

from app.adapters.usn_journal import USNJournalParser
from app.security.evidence_signing import EvidenceSigningService


COLLECTOR_ID = "UAS-USN-COLLECTOR-V2"
HOST_ID = "HOST-WIN-001"


def collect_signed_usn(
    csv_path=r"C:\ProgramData\UAS-USN-Collector\evidence\usn_capture.csv",
    output_path=r"C:\ProgramData\UAS-USN-Collector\evidence\usn_signed_evidence.json",
    private_key_path=r"C:\ProgramData\UAS-USN-Collector\keys\usn_v2_private.pem",
    target_filename=None,
    volume_id=None,
    journal_id=None,
    start_usn=None,
    end_usn=None,
):
    if volume_id is None or journal_id is None:
        raise ValueError("Verified volume and journal identity are required")

    if volume_id is not None:
        if not re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            volume_id,
        ):
            raise ValueError("Invalid volume GUID")

        if not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", journal_id):
            raise ValueError("Invalid journal ID")

        volume_id = volume_id.lower()
        journal_id = f"0x{int(journal_id, 16):016x}"

    private_path = Path(private_key_path)

    if not private_path.is_file():
        raise FileNotFoundError("USN collector private key not found")

    private_key = private_path.read_text(encoding="utf-8")

    records = USNJournalParser.parse_file(
        csv_path,
        target_filename,
    )

    if (start_usn is None) != (end_usn is None):
        raise ValueError("Both capture boundaries are required")

    if start_usn is not None:
        if not 0 <= start_usn < end_usn:
            raise ValueError("Invalid capture range")

        for record in records:
            if not start_usn <= int(record["usn"]) < end_usn:
                raise ValueError("Record outside captured journal range")

    signed_records = []

    for record in records:
        if not record["file_reference_id"] or not record["parent_reference_id"]:
            continue

        evidence_id = (
            f"USN-{volume_id}-{journal_id}-{record['usn']}"
        )

        manifest = EvidenceSigningService.create_manifest(
            evidence_id=evidence_id,
            source="WINDOWS_USN_JOURNAL",
            native_record_id=record["usn"],
            host_id=HOST_ID,
            timestamp=record["timestamp"],
            digest=record["digest"],
            provenance="NTFS USN Journal CSV signed by UAS-USN-COLLECTOR-V2",
            collector_id=COLLECTOR_ID,
        )

        if volume_id is not None:
            manifest.update({
                "volume_id": volume_id,
                "journal_id": journal_id,
                "file_reference_id": record["file_reference_id"],
                "parent_reference_id": record["parent_reference_id"],
            })

        if start_usn is not None:
            manifest["capture_start_usn"] = start_usn
            manifest["capture_end_usn"] = end_usn

        signed = EvidenceSigningService.sign_manifest(
            manifest,
            private_key,
        )

        signed_records.append({
            **record,
            "evidence_id": evidence_id,
            "collector_id": COLLECTOR_ID,
            "collector_manifest": signed.manifest,
            "collector_signature": signed.signature,
            "collector_algorithm": signed.algorithm,
        })

    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)

    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=destination.parent,
            delete=False,
        ) as output:
            temporary = Path(output.name)
            json.dump(signed_records, output, indent=2)
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary, destination)

    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

    return len(signed_records)


if __name__ == "__main__":
    count = collect_signed_usn()
    print(f"Signed USN records: {count}")
