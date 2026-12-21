
import json
from pathlib import Path

from app.adapters.usn_journal import USNJournalParser
from app.security.evidence_signing import EvidenceSigningService


COLLECTOR_ID = "UAS-USN-COLLECTOR"
HOST_ID = "HOST-WIN-001"


def collect_signed_usn(
    csv_path=r"C:\UAS_Demo\usn_evidence.csv",
    output_path=r"C:\UAS_Demo\usn_signed_evidence.json",
    private_key_path=r"C:\UAS_Demo\usn_collector_private.pem",
):
    private_path = Path(private_key_path)

    if not private_path.is_file():
        raise FileNotFoundError("USN collector private key not found")

    private_key = private_path.read_text(encoding="utf-8")

    records = USNJournalParser.parse_file(
        csv_path,
        "UAS_FINAL_DEMO.txt",
    )

    signed_records = []

    for record in records:
        evidence_id = f"USN-{record['usn']}"

        manifest = EvidenceSigningService.create_manifest(
            evidence_id=evidence_id,
            source="WINDOWS_USN_JOURNAL",
            native_record_id=record["usn"],
            host_id=HOST_ID,
            timestamp=record["timestamp"],
            digest=record["digest"],
            provenance="USN Journal CSV collected and signed by UAS-USN-COLLECTOR",
            collector_id=COLLECTOR_ID,
        )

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

    destination.write_text(
        json.dumps(signed_records, indent=2),
        encoding="utf-8",
    )

    return len(signed_records)


if __name__ == "__main__":
    count = collect_signed_usn()
    print(f"Signed USN records: {count}")
