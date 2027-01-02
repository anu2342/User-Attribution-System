"""Time-range hints for content-addressed USN archives."""

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone

MAX_INDEX_BYTES = 8192
MAX_BATCH_BYTES = 64 * 1024 * 1024


def parse_time(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError("Missing timezone")
    return timestamp.astimezone(timezone.utc)


def index_path(path):
    return path.with_suffix(".idx")


def write_index(path, payload):
    digest = hashlib.sha256(payload).hexdigest()

    if path.name != f"usn-{digest}.json":
        raise ValueError("Archive digest mismatch")

    records = json.loads(payload)

    if not isinstance(records, list):
        raise ValueError("Invalid archive batch")

    times = []

    for item in records:
        try:
            timestamp = item["timestamp"]
            if item["collector_manifest"]["timestamp"] != timestamp:
                raise ValueError("Timestamp mismatch")
            times.append(parse_time(timestamp))
        except (KeyError, TypeError, ValueError):
            return False

    if not times:
        return False

    data = {
        "schema_version": 1,
        "archive": path.name,
        "sha256": digest,
        "size": len(payload),
        "records": len(records),
        "start": min(times).isoformat(),
        "end": max(times).isoformat(),
    }

    temporary = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            delete=False,
        ) as handle:
            temporary = handle.name
            json.dump(data, handle)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary, index_path(path))
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)

    return True


def select_archive(path, start_time, end_time):
    if start_time is None or end_time is None:
        return True, None

    index = index_path(path)

    if not index.exists():
        return True, None

    try:
        if path.is_symlink() or index.is_symlink():
            raise ValueError("Unexpected symlink")

        with index.open("rb") as handle:
            raw = handle.read(MAX_INDEX_BYTES + 1)

        if len(raw) > MAX_INDEX_BYTES:
            raise ValueError("Index size limit exceeded")

        data = json.loads(raw)

        if data["schema_version"] != 1:
            raise ValueError("Unsupported index version")

        if data["archive"] != path.name:
            raise ValueError("Archive name mismatch")

        if path.name != f'usn-{data["sha256"]}.json':
            raise ValueError("Index digest mismatch")

        if data["size"] != path.stat().st_size:
            raise ValueError("Archive size mismatch")

        first = parse_time(data["start"])
        last = parse_time(data["end"])

        if first > last:
            raise ValueError("Invalid index interval")

        if last < start_time or first > end_time:
            # Indexes are hints, not authenticated evidence.
            return False, (
                "USN archive selection used protected "
                "time-index metadata; excluded batch "
                "coverage is not independently authenticated."
            )

        return True, None

    except (OSError, ValueError, TypeError, KeyError):
        return True, "Invalid USN index; bounded fallback used."
