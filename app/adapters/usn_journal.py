
import csv
import io
import hashlib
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
        "RENAME_OLD_NAME": {"rename old name"},
        "RENAME_NEW_NAME": {"rename new name"},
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

    @classmethod
    def parse_file(cls, csv_path: str, target_filename: str):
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

                if row[1].casefold() != target_filename.casefold():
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

                records.append({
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

        return cls.classify_reasons(row[4].split("|"))
