"""Protected scheduled USN collection with recoverable publication."""

import hashlib
from app.evidence.usn_index import write_index
import json
import os
import shutil
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.adapters.usn_live_capture import (
    query_identity,
    capture_and_sign,
)
from app.adapters.usn_journal import USNJournalParser
from app.security.evidence_signing import (
    EvidenceSigningService,
    SignedEvidenceManifest,
)

ROOT = Path(r"C:\ProgramData\UAS-USN-Collector")
EVIDENCE = ROOT / "evidence"
ARCHIVE = EVIDENCE / "archive"
LATEST = EVIDENCE / "usn_signed_evidence.json"
CURSOR = EVIDENCE / "collection_cursor.json"
STAGING = EVIDENCE / "pending_capture.json"
LOCK = EVIDENCE / "collection.lock"
PUBLIC_KEY = ROOT / "keys" / "usn_v2_public.pem"
TRUST_CONFIG = ROOT / "keys" / "approved_fingerprint.txt"

MAX_BATCH_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024
MAX_RECORDS = 100000


@contextmanager
def collection_lock():
    with LOCK.open("a+b") as handle:
        handle.seek(0)

        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(
                    handle.fileno(), msvcrt.LK_NBLCK, 1
                )
            except OSError as exc:
                raise RuntimeError(
                    "Another USN collection is active"
                ) from exc

            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(
                    handle.fileno(), msvcrt.LK_UNLCK, 1
                )
        else:
            import fcntl

            try:
                fcntl.flock(
                    handle.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )
            except OSError as exc:
                raise RuntimeError(
                    "Another USN collection is active"
                ) from exc

            try:
                yield
            finally:
                fcntl.flock(
                    handle.fileno(), fcntl.LOCK_UN
                )


def atomic_write(path, data):
    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            delete=False,
        ) as output:
            temporary = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary, path)

    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def bounded_read(path):
    if path.is_symlink():
        raise RuntimeError("Unexpected evidence symlink")

    with path.open("rb") as handle:
        payload = handle.read(MAX_BATCH_BYTES + 1)

    if len(payload) > MAX_BATCH_BYTES:
        raise RuntimeError("Evidence batch exceeds size limit")

    return payload


def verify_batch(path):
    payload = bounded_read(path)
    records = json.loads(payload.decode("utf-8"))

    if not isinstance(records, list):
        raise RuntimeError("Invalid evidence batch format")

    if len(records) > MAX_RECORDS:
        raise RuntimeError("Evidence record limit exceeded")

    public_key = PUBLIC_KEY.read_text(encoding="utf-8")
    expected = TRUST_CONFIG.read_text(
        encoding="utf-8"
    ).strip().lower()

    if EvidenceSigningService.fingerprint(public_key) != expected:
        raise RuntimeError("Unexpected collector public key")

    seen = set()

    for item in records:
        manifest = item["collector_manifest"]

        signed = SignedEvidenceManifest(
            manifest=manifest,
            signature=item["collector_signature"],
            algorithm=item["collector_algorithm"],
        )

        if not EvidenceSigningService.verify_manifest(
            signed, public_key
        ):
            raise RuntimeError("Invalid evidence signature")

        if manifest["host_id"] != "HOST-WIN-001":
            raise RuntimeError("Unexpected evidence host")

        if manifest["source"] != "WINDOWS_USN_JOURNAL":
            raise RuntimeError("Unexpected evidence source")

        if manifest["collector_id"] != "UAS-USN-COLLECTOR-V2":
            raise RuntimeError("Unexpected collector identity")

        for key in (
            "evidence_id", "digest",
            "timestamp", "collector_id",
        ):
            if manifest[key] != item[key]:
                raise RuntimeError(
                    f"Manifest mismatch: {key}"
                )

        if manifest["native_record_id"] != str(item["usn"]):
            raise RuntimeError("Native record identity mismatch")

        digest = hashlib.sha256(
            item["raw_event_data"].encode("utf-8")
        ).hexdigest()

        if digest != manifest["digest"]:
            raise RuntimeError("Evidence digest mismatch")

        USNJournalParser.validate_signed_fields(item)
        USNJournalParser.validate_bound_identity(item)

        if item["evidence_id"] in seen:
            raise RuntimeError("Duplicate evidence identity")

        seen.add(item["evidence_id"])

    return payload, records


def publish_archive_index(destination, payload):
    private_path = PUBLIC_KEY.with_name("usn_v2_private.pem")

    if not private_path.is_file():
        # No authenticated index: reader must use fallback.
        return False

    _, records = verify_batch(destination)

    if not records:
        return False

    private_key = private_path.read_text(encoding="utf-8")
    public_key = PUBLIC_KEY.read_text(encoding="utf-8")

    if not EvidenceSigningService.keys_match(
        private_key, public_key
    ):
        raise RuntimeError("Index signing key mismatch")

    return write_index(
        destination, payload,
        private_key=private_key,
        host_id="HOST-WIN-001",
    )


def archive_batch(payload):
    digest = hashlib.sha256(payload).hexdigest()
    destination = ARCHIVE / f"usn-{digest}.json"

    if destination.exists():
        existing = bounded_read(destination)

        if hashlib.sha256(existing).hexdigest() != digest:
            raise RuntimeError("Existing archive digest mismatch")

        publish_archive_index(destination, existing)
        return destination

    archive_size = sum(
        path.stat().st_size
        for path in ARCHIVE.glob("usn-*.json")
    )

    if archive_size + len(payload) > MAX_ARCHIVE_BYTES:
        raise RuntimeError("Archive capacity reached")

    atomic_write(destination, payload)

    if hashlib.sha256(
        bounded_read(destination)
    ).hexdigest() != digest:
        raise RuntimeError("Archive verification failed")

    publish_archive_index(destination, payload)
    return destination


def save_cursor(identity, next_usn):
    state = {
        "volume_id": identity["volume_id"],
        "journal_id": identity["journal_id"],
        "next_usn": next_usn,
        "updated_at": datetime.now(
            timezone.utc
        ).isoformat(),
    }

    atomic_write(
        CURSOR,
        json.dumps(state, indent=2).encode("utf-8"),
    )


def collect_once():
    if shutil.disk_usage(ROOT).free < MIN_FREE_BYTES:
        raise RuntimeError("Insufficient free disk space")

    identity = query_identity()

    # Discard interrupted staging output, never published evidence.
    # The persisted cursor determines the next capture.
    STAGING.unlink(missing_ok=True)

    if not CURSOR.exists():
        if LATEST.exists():
            payload, _ = verify_batch(LATEST)
            archive_batch(payload)

        save_cursor(identity, identity["next_usn"])

        print("INITIALIZED", identity)
        return

    state = json.loads(CURSOR.read_text(encoding="utf-8"))

    for field in ("volume_id", "journal_id"):
        if state[field] != identity[field]:
            raise RuntimeError(
                f"{field} changed; manual review required"
            )

    start = state["next_usn"]
    boundary = identity["next_usn"]

    if type(start) is not int:
        raise RuntimeError("Invalid cursor type")

    if not identity["first_usn"] <= start <= boundary:
        raise RuntimeError("Journal cursor expired or invalid")

    if start == boundary:
        print("NO_NEW_RECORDS")
        return

    if LATEST.exists():
        previous, _ = verify_batch(LATEST)
        archive_batch(previous)

    archive_size = sum(
        path.stat().st_size
        for path in ARCHIVE.glob("usn-*.json")
    )

    if archive_size + MAX_BATCH_BYTES > MAX_ARCHIVE_BYTES:
        raise RuntimeError("Insufficient archive capacity")

    try:
        result = capture_and_sign(
            start, output_path=STAGING
        )

        for field in ("volume_id", "journal_id"):
            if result[field] != identity[field]:
                raise RuntimeError("Capture identity mismatch")

        if result["observed_next_usn"] < boundary:
            raise RuntimeError("Capture boundary mismatch")

        payload, records = verify_batch(STAGING)

        if len(records) != result["signed_records"]:
            raise RuntimeError("Signed record count mismatch")

        for item in records:
            manifest = item["collector_manifest"]

            for field in ("volume_id", "journal_id"):
                if manifest[field] != identity[field]:
                    raise RuntimeError("Record identity mismatch")

            if manifest["capture_start_usn"] != start:
                raise RuntimeError("Record start boundary mismatch")

            if (
                manifest["capture_end_usn"]
                != result["observed_next_usn"]
            ):
                raise RuntimeError("Record end boundary mismatch")

        if not records:
            raise RuntimeError(
                "Empty capture; cursor retained for review"
            )

        # Publication order:
        # 1. Preserve verified archive.
        # 2. Publish verified latest batch.
        # 3. Advance cursor.
        destination = archive_batch(payload)
        atomic_write(LATEST, payload)
        save_cursor(identity, boundary)

        print(json.dumps({
            "status": "SUCCESS",
            "verified_records": len(records),
            "start_usn": start,
            "next_usn": boundary,
            "archive": str(destination),
        }))

    finally:
        STAGING.unlink(missing_ok=True)


def main():
    with collection_lock():
        collect_once()


if __name__ == "__main__":
    main()
