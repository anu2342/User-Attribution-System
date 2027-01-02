"""Rebuild indexes from existing content-addressed archives."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.evidence.usn_index import write_index, MAX_BATCH_BYTES
from app.evidence.usn_archive import ARCHIVE_PATTERN

archive = Path(sys.argv[1])

if not archive.is_dir() or archive.is_symlink():
    raise SystemExit("Invalid archive directory")

created = 0
skipped = 0

for path in sorted(archive.iterdir()):
    if not ARCHIVE_PATTERN.fullmatch(path.name):
        continue

    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Invalid archive file")

        with path.open("rb") as handle:
            payload = handle.read(MAX_BATCH_BYTES + 1)

        if len(payload) > MAX_BATCH_BYTES:
            raise ValueError("Batch too large")

        if write_index(path, payload):
            created += 1
        else:
            skipped += 1

    except (OSError, ValueError, TypeError) as exc:
        skipped += 1
        print("REJECTED:", path.name, str(exc))

print("INDEXED:", created)
print("SKIPPED:", skipped)
