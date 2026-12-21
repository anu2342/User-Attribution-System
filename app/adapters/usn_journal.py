
import csv
import hashlib
from datetime import datetime
from pathlib import Path


class USNJournalParser:

    DATA_CHANGE_REASONS = {
        "Data extend",
        "Data overwrite",
        "Data truncation",
    }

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

                if not reasons.intersection(
                    cls.DATA_CHANGE_REASONS
                ):
                    continue

                try:
                    timestamp = datetime.strptime(
                        timestamp_text,
                        "%d-%m-%Y %H:%M:%S",
                    ).astimezone()
                except ValueError:
                    continue

                raw_record = ",".join(row)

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
                    "operation_confirmed": True,
                    "actor_identity": None,
                })

        return records
