from pathlib import Path

from app.config import settings
from app.security.evidence_signing import EvidenceSigningService


def main():
    private_path = settings.linux_collector_private_key_path
    public_path = settings.linux_collector_public_key_path

    private_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    if private_path.exists() or public_path.exists():
        raise FileExistsError(
            "Linux collector keys already exist. "
            "Refusing to overwrite existing keys."
        )

    private_key, public_key = (
        EvidenceSigningService.generate_key_pair()
    )

    private_path.write_text(
        private_key,
        encoding="utf-8",
    )

    public_path.write_text(
        public_key,
        encoding="utf-8",
    )

    private_path.chmod(0o600)
    public_path.chmod(0o644)

    fingerprint = EvidenceSigningService.fingerprint(
        public_key
    )

    print("Linux collector keys generated.")
    print(f"Private key: {private_path}")
    print(f"Public key: {public_path}")
    print(f"Collector ID: {settings.linux_collector_id}")
    print(f"Key ID: {settings.linux_collection_key_id}")
    print(f"Public key fingerprint: {fingerprint}")


if __name__ == "__main__":
    main()
