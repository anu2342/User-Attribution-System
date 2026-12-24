
import os
from pathlib import Path

from dotenv import load_dotenv # type: ignore

# Load project .env before initializing Settings.
load_dotenv()


def get_default_key_directory() -> Path:
    if os.name == "nt":
        local_app_data = os.getenv("LOCALAPPDATA")

        if not local_app_data:
            raise RuntimeError("LOCALAPPDATA is not configured")

        return Path(local_app_data) / "UAS" / "keys"

    state_directory = Path(
        os.getenv(
            "XDG_STATE_HOME",
            str(Path.home() / ".local" / "state"),
        )
    )
    return state_directory / "uas" / "keys"


class Settings:
    def __init__(self):
        self.collector_id = os.getenv(
            "UAS_COLLECTOR_ID",
            "UAS-LOCAL-COLLECTOR",
        )
        self.collection_key_id = os.getenv(
            "UAS_COLLECTION_KEY_ID",
            "UAS-KEY-001",
        )

        # Independently approved collector trust anchor.
        self.approved_collector_fingerprint = os.getenv(
            "UAS_APPROVED_COLLECTOR_FINGERPRINT",
            "",
        ).strip().lower()

        key_directory = get_default_key_directory()

        # Service signing keys.
        self.signing_private_key_path = Path(
            os.getenv(
                "UAS_SIGNING_PRIVATE_KEY",
                str(key_directory / "uas_collector_private.pem"),
            )
        )
        self.signing_public_key_path = Path(
            os.getenv(
                "UAS_SIGNING_PUBLIC_KEY",
                str(key_directory / "uas_collector_public.pem"),
            )
        )

        # Separate Linux collector identity and signing keys.
        self.linux_collector_id = os.getenv(
            "UAS_LINUX_COLLECTOR_ID",
            "UAS-LINUX-COLLECTOR-001",
        )

        self.linux_collection_key_id = os.getenv(
            "UAS_LINUX_COLLECTION_KEY_ID",
            "UAS-LINUX-KEY-001",
        )

        self.linux_collector_private_key_path = Path(
            os.getenv(
                "UAS_LINUX_COLLECTOR_PRIVATE_KEY",
                str(key_directory / "linux_collector_private.pem"),
            )
        )

        self.linux_collector_public_key_path = Path(
            os.getenv(
                "UAS_LINUX_COLLECTOR_PUBLIC_KEY",
                str(key_directory / "linux_collector_public.pem"),
            )
        )

        # Separate Windows collector keys.
        self.collector_private_key_path = Path(
            os.getenv(
                "UAS_COLLECTOR_PRIVATE_KEY",
                str(key_directory / "windows_collector_private.pem"),
            )
        )
        self.collector_public_key_path = Path(
            os.getenv(
                "UAS_COLLECTOR_PUBLIC_KEY",
                str(key_directory / "windows_collector_public.pem"),
            )
        )


settings = Settings()
