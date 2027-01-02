
import csv
import io
import hashlib
import re
from datetime import datetime
from pathlib import Path


class USNJournalParser:

    DATA_CHANGE_REASONS = {
        "Data extend",
        "Data overwrite",
        "Data truncation",
    }

    OPERATION_REASONS = {
        "CREATED": {"file create"},
        "DELETED": {"file delete"},
        "MODIFIED": {
            "data extend",
            "data overwrite",
            "data truncation",
        },
        "METADATA_CHANGED": {
            "basic info change",
            "security change",
            "ea change",
            "reparse point change",
            "compression change",
            "encryption change",
        },
        "RENAME_OLD_NAME": {"rename old name", "rename: old name"},
        "RENAME_NEW_NAME": {"rename new name", "rename: new name"},
    }

    @classmethod
    def classify_reasons(cls, reasons):
        normalized = {
            reason.strip().casefold()
            for reason in reasons
        }

        return [
            operation
            for operation, supported in cls.OPERATION_REASONS.items()
            if normalized.intersection(supported)
        ]

    @staticmethod
    def extract_file_identity(row):
        if len(row) < 10:
            return None, None

        def normalize(value):
            value = value.strip().lower().removeprefix("0x")
            if len(value) not in (16, 32):
                return None
            if any(char not in "0123456789abcdef" for char in value):
                return None
            if int(value, 16) == 0:
                return None
            return value.zfill(32)

        return normalize(row[8]), normalize(row[9])

    @classmethod
    def parse_file(cls, csv_path: str, target_filename: str | None = None):
        path = Path(csv_path)

        if not path.is_file():
            raise FileNotFoundError(
                f"USN evidence file not found: {path}"
            )

        records = []

        with path.open(
            "r",
            encoding="utf-8-sig",
            newline="",
        ) as file:
            reader = csv.reader(file)

            for row in reader:
                if len(row) < 6:
                    continue

                if target_filename is not None and row[1].casefold() != target_filename.casefold():
                    continue

                reason_code = row[3]
                reason_description = row[4]
                timestamp_text = row[5]

                reasons = {
                    item.strip()
                    for item in reason_description.split("|")
                }

                operations = cls.classify_reasons(reasons)

                if not operations:
                    continue

                try:
                    timestamp = datetime.strptime(
                        timestamp_text,
                        "%d-%m-%Y %H:%M:%S",
                    ).astimezone()
                except ValueError:
                    continue

                buffer = io.StringIO(newline="")
                csv.writer(buffer, lineterminator="").writerow(row)
                raw_record = buffer.getvalue()

                file_id, parent_id = cls.extract_file_identity(row)

                records.append({
                    "file_reference_id": file_id,
                    "parent_reference_id": parent_id,
                    "source": "WINDOWS_USN_JOURNAL",
                    "filename": row[1],
                    "usn": row[0],
                    "reason_code": reason_code,
                    "reason": reason_description,
                    "timestamp": timestamp.isoformat(),
                    "raw_event_data": raw_record,
                    "digest": hashlib.sha256(
                        raw_record.encode("utf-8")
                    ).hexdigest(),
                    "operation_types": operations,
                    "operation_confirmed": True,
                    "actor_identity": None,
                })

        return records


    @classmethod
    def validate_signed_fields(cls, item):
        rows = list(csv.reader(
            io.StringIO(item["raw_event_data"]),
            strict=True,
        ))
        if len(rows) != 1:
            raise ValueError("Invalid signed USN record count")
        row = rows[0]

        if len(row) < 6:
            raise ValueError("Invalid signed USN row")

        if str(item["usn"]) != row[0]:
            raise ValueError("USN record ID mismatch")

        if item["filename"] != row[1]:
            raise ValueError("USN filename mismatch")

        if item["reason_code"] != row[3]:
            raise ValueError("USN reason code mismatch")

        if item["reason"] != row[4]:
            raise ValueError("USN reason mismatch")

        timestamp = datetime.fromisoformat(item["timestamp"])

        if timestamp.tzinfo is None:
            raise ValueError("USN timestamp timezone missing")

        original_time = datetime.strptime(
            row[5], "%d-%m-%Y %H:%M:%S"
        )

        if timestamp.replace(tzinfo=None) != original_time:
            raise ValueError("USN timestamp mismatch")

        file_id, parent_id = cls.extract_file_identity(row)

        if "file_reference_id" in item:
            if item["file_reference_id"] != file_id:
                raise ValueError("USN file identity mismatch")

        if "parent_reference_id" in item:
            if item["parent_reference_id"] != parent_id:
                raise ValueError("USN parent identity mismatch")

        return cls.classify_reasons(row[4].split("|"))


    @classmethod
    def validate_bound_identity(cls, item):
        operations = cls.validate_signed_fields(item)
        manifest = item["collector_manifest"]

        volume = manifest.get("volume_id")
        journal = manifest.get("journal_id")

        if not isinstance(volume, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            volume,
        ):
            raise ValueError("Missing or invalid signed volume identity")

        if not isinstance(journal, str) or not re.fullmatch(
            r"0x[0-9a-f]{16}", journal
        ):
            raise ValueError("Missing or invalid signed journal identity")

        row = next(csv.reader(
            io.StringIO(item["raw_event_data"]), strict=True
        ))

        file_id, parent_id = cls.extract_file_identity(row)

        if not file_id or not parent_id:
            raise ValueError("Missing stable NTFS identity")

        if manifest.get("file_reference_id") != file_id:
            raise ValueError("Signed NTFS file identity mismatch")

        if manifest.get("parent_reference_id") != parent_id:
            raise ValueError("Signed NTFS parent identity mismatch")

        start = manifest.get("capture_start_usn")
        end = manifest.get("capture_end_usn")
        usn = int(row[0])

        if (
            manifest.get("collector_id") == "UAS-USN-COLLECTOR-V2"
            or start is not None
            or end is not None
        ):
            if (
                type(start) is not int
                or type(end) is not int
                or not 0 <= start <= usn < end
            ):
                raise ValueError("Invalid signed USN capture boundaries")

        return {
            "host_id": manifest["host_id"],
            "volume_id": volume,
            "journal_id": journal,
            "file_reference_id": file_id,
            "parent_reference_id": parent_id,
            "filename": row[1],
            "usn": int(row[0]),
            "timestamp": datetime.fromisoformat(item["timestamp"]),
            "operations": operations,
            "evidence_id": item["evidence_id"],
        }

    @staticmethod
    def pair_rename_records(records, max_delay_seconds=5):
        """Pair previously signature-validated, identity-bound records."""
        groups = {}

        for record in records:
            key = (
                record["host_id"],
                record["volume_id"],
                record["journal_id"],
                record["file_reference_id"],
            )
            groups.setdefault(key, []).append(record)

        pairs = []

        for group in groups.values():
            group.sort(key=lambda record: record["usn"])
            pending = None

            for record in group:
                operations = record["operations"]

                if (
                    "RENAME_OLD_NAME" in operations
                    and "RENAME_NEW_NAME" in operations
                ):
                    pending = None
                    continue

                if "RENAME_OLD_NAME" in operations:
                    if pending is not None:
                        # Multiple unmatched old names are ambiguous.
                        return []
                    pending = record
                    continue

                if "RENAME_NEW_NAME" not in operations:
                    continue

                if pending is None:
                    continue

                delay = (
                    record["timestamp"] - pending["timestamp"]
                ).total_seconds()

                changed = (
                    record["filename"] != pending["filename"]
                    or record["parent_reference_id"]
                    != pending["parent_reference_id"]
                )

                if (
                    0 <= delay <= max_delay_seconds
                    and record["usn"] > pending["usn"]
                    and changed
                ):
                    pairs.append({
                        "old": pending,
                        "new": record,
                        "evidence_ids": [
                            pending["evidence_id"],
                            record["evidence_id"],
                        ],
                    })

                pending = None

        return pairs
