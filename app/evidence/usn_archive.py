"""Bounded retrieval of protected USN evidence batches."""

import hashlib
import json
import re
from pathlib import Path
from app.evidence.usn_index import select_archive

MAX_BATCH_BYTES = 64 * 1024 * 1024
MAX_QUERY_BYTES = 128 * 1024 * 1024
MAX_QUERY_RECORDS = 100000
MAX_ARCHIVE_FILES = 512

ARCHIVE_PATTERN = re.compile(r"usn-([0-9a-f]{64})\.json")


def load_usn_batches(
    latest_path, start_time=None, end_time=None,
    registry=None, host_id=None,
):
    latest_path = Path(latest_path)
    archive = latest_path.parent / "archive"

    limitations = []
    records = []
    total_bytes = 0

    paths = []

    if latest_path.is_file():
        paths.append(latest_path)

    if archive.is_symlink():
        return [], ["USN archive symlink rejected."]

    if archive.is_dir():
        historical = []

        for path in archive.iterdir():
            if not ARCHIVE_PATTERN.fullmatch(path.name):
                continue

            selected, warning = select_archive(
                path, start_time, end_time, registry, host_id
            )

            if warning:
                limitations.append(warning)

            if not selected:
                continue

            historical.append(path)

            if len(historical) > MAX_ARCHIVE_FILES:
                return [], [
                    "USN archive file query limit exceeded."
                ]

        paths.extend(sorted(historical))

    if not paths:
        return [], ["Signed USN evidence file was not found."]

    for path in paths:
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError("Invalid evidence file type")

            remaining = MAX_QUERY_BYTES - total_bytes
            limit = min(MAX_BATCH_BYTES, remaining)

            with path.open("rb") as file:
                payload = file.read(limit + 1)

            if len(payload) > limit:
                return [], [
                    "Signed USN evidence exceeds size limit."
                ]

            total_bytes += len(payload)

            if path != latest_path:
                match = ARCHIVE_PATTERN.fullmatch(path.name)

                if hashlib.sha256(payload).hexdigest() != match.group(1):
                    raise ValueError("Archive SHA-256 mismatch")

            batch = json.loads(payload.decode("utf-8"))

            if not isinstance(batch, list):
                raise ValueError("Invalid evidence batch format")

            if len(records) + len(batch) > MAX_QUERY_RECORDS:
                return [], [
                    "Signed USN evidence exceeds record limit."
                ]

            records.extend(batch)

        except (OSError, UnicodeError, ValueError) as exc:
            limitations.append(
                f"USN batch {path.name} rejected: {exc}"
            )

    # Remove identical copies from overlapping archive batches.
    # Different signed versions are retained for validation.
    unique = []
    seen = set()

    for item in records:
        if not isinstance(item, dict):
            continue

        canonical = json.dumps(
            item,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        digest = hashlib.sha256(canonical).digest()

        if digest not in seen:
            seen.add(digest)
            unique.append(item)

    return unique, limitations
