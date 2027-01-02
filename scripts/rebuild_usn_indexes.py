"""Migrate verified archives to authenticated indexes."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.adapters import scheduled_usn as job
from app.evidence.usn_archive import ARCHIVE_PATTERN

created = 0
skipped = 0

with job.collection_lock():
    if job.ARCHIVE.is_symlink() or not job.ARCHIVE.is_dir():
        raise SystemExit("Invalid archive directory")

    for path in sorted(job.ARCHIVE.iterdir()):
        if not ARCHIVE_PATTERN.fullmatch(path.name):
            continue

        try:
            payload, _ = job.verify_batch(path)

            if job.publish_archive_index(path, payload):
                created += 1
            else:
                skipped += 1

        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
            skipped += 1
            print("REJECTED:", path.name, str(exc))

print("SIGNED INDEXES:", created)
print("SKIPPED:", skipped)

if skipped:
    raise SystemExit(1)
