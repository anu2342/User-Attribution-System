
from pathlib import Path
import os
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.security.evidence_signing import EvidenceSigningService


KEY_DIR = Path(os.environ["LOCALAPPDATA"]) / "UAS" / "keys"

PRIVATE_KEY_PATH = KEY_DIR / "uas_collector_private.pem"
PUBLIC_KEY_PATH = KEY_DIR / "uas_collector_public.pem"


def main():
    private_key = PRIVATE_KEY_PATH.read_text(encoding="utf-8")
    public_key = PUBLIC_KEY_PATH.read_text(encoding="utf-8")

    manifest = EvidenceSigningService.create_manifest(
        evidence_id="UAS-KEY-TEST-001",
        source="UAS_KEY_TEST",
        native_record_id="TEST-001",
        host_id="HOST-WIN-001",
        timestamp="2026-12-20T12:00:00+05:30",
        digest="a" * 64,
        provenance="Local signing key verification test",
        collector_id="UAS-LOCAL-COLLECTOR",
    )

    signed = EvidenceSigningService.sign_manifest(
        manifest,
        private_key,
    )

    verified = EvidenceSigningService.verify_manifest(
        signed,
        public_key,
    )

    print("Key pair verification:", verified)
    print(
        "Public key fingerprint:",
        EvidenceSigningService.fingerprint(public_key),
    )


if __name__ == "__main__":
    main()
