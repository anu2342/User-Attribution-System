
import hashlib
from datetime import datetime, timezone
from typing import Optional

from app.evidence.provider import NormalizedEvidenceRecord


class WindowsSecurityAdapter:

    def __init__(
        self,
        host_id: str,
        boot_id: Optional[str] = None,
        collector_id: Optional[str] = None,
        collection_key_id: Optional[str] = None,
    ):
        self.host_id = host_id
        self.boot_id = boot_id
        self.collector_id = collector_id
        self.collection_key_id = collection_key_id

    def _match_deletion(self, deletion, file_events):
        fields = (
            "subject_sid",
            "subject_logon_id",
            "process_id",
            "handle_id",
            "computer",
        )

        def identity(event):
            return tuple(
                str(event.get(field) or "").strip().casefold()
                for field in fields
            )

        expected = identity(deletion)

        if not all(expected):
            return None

        if expected[1] in ("0", "0x0") or expected[3] in ("0", "0x0"):
            return None

        deletion_time = self._parse_time(deletion["timestamp"])
        candidates = []

        for event in file_events:
            if identity(event) != expected:
                continue

            if event.get("verified_boot_id") != deletion.get("verified_boot_id"):
                continue

            event_time = self._parse_time(event["timestamp"])
            delay = (deletion_time - event_time).total_seconds()

            if not 0 <= delay <= 30:
                continue

            try:
                if int(event["record_id"]) >= int(deletion["record_id"]):
                    continue
                mask = int(str(event.get("access_mask")), 0)
            except (KeyError, ValueError, TypeError):
                continue

            if not 0 <= mask <= 0xFFFFFFFF:
                continue

            if not mask & 0x10000:
                continue

            if not event.get("object_name"):
                continue

            if str(event.get("object_type")).casefold() != "file":
                continue

            candidates.append(event)

        paths = {
            event["object_name"].casefold()
            for event in candidates
        }

        if len(paths) != 1:
            return None

        return max(
            candidates,
            key=lambda event: int(event["record_id"]),
        )

    @staticmethod
    def classify_access_rights(access_mask):
        try:
            value = int(str(access_mask), 0)
        except (ValueError, TypeError):
            return []

        if not 0 <= value <= 0xFFFFFFFF:
            return []

        rights = []

        if value & 0x2:
            rights.append("WRITE_DATA")

        if value & 0x4:
            rights.append("APPEND_DATA")

        if value & 0x10:
            rights.append("WRITE_EXTENDED_ATTRIBUTES")

        if value & 0x100:
            rights.append("WRITE_ATTRIBUTES")

        if value & 0x10000:
            rights.append("DELETE_ACCESS")

        if value & 0x40000:
            rights.append("WRITE_DAC")

        if value & 0x80000:
            rights.append("WRITE_OWNER")

        return rights

    def normalize(self, events: list[dict]):

        file_events = []
        login_events = []

        for event in events:
            event_id = str(event.get("event_id"))

            if event_id == "4663":
                file_events.append(event)
            elif event_id == "4624":
                login_events.append(event)

        results = []

        for file_event in file_events:
            file_time = self._parse_time(
                file_event["timestamp"]
            )
            raw_xml = file_event.get("raw_xml")

            digest = (
                hashlib.sha256(
                    raw_xml.encode("utf-8")
                ).hexdigest()
                if isinstance(raw_xml, str) and raw_xml
                else None
            )

            subject_sid = file_event.get("subject_sid")
            logon_id = file_event.get("subject_logon_id")

            matching_login = None

            for login in login_events:
                login_time = self._parse_time(
                    login["timestamp"]
                )

                same_sid = (
                    login.get("target_sid") == subject_sid
                )
                same_logon = (
                    str(login.get("target_logon_id", "")).lower()
                    == str(logon_id or "").lower()
                )

                file_computer = str(
                    file_event.get("computer") or ""
                ).casefold()
                login_computer = str(
                    login.get("computer") or ""
                ).casefold()

                valid_identity = (
                    bool(subject_sid)
                    and bool(logon_id)
                    and str(logon_id).casefold() not in ("0", "0x0")
                )

                same_computer = (
                    file_computer == login_computer
                )

                if (
                    valid_identity
                    and same_sid
                    and same_logon
                    and same_computer
                    and login.get("verified_boot_id")
                        == file_event.get("verified_boot_id")
                    and login_time <= file_time
                ):
                    if (
                        matching_login is None
                        or login_time > self._parse_time(
                            matching_login["timestamp"]
                        )
                    ):
                        matching_login = login

            access_mask = str(
                file_event.get("access_mask", "")
            )

            try:
                access_value = int(access_mask, 0)
            except (ValueError, TypeError):
                access_value = 0

            if not 0 <= access_value <= 0xFFFFFFFF:
                access_value = 0

            has_write_access = bool(access_value & 0x6)

            manifest = file_event.get("collector_manifest")
            signature = file_event.get("collector_signature")
            algorithm = file_event.get("collector_algorithm")

            record = NormalizedEvidenceRecord(
                evidence_id=f"WIN-{file_event['record_id']}",
                source="WINDOWS_SECURITY",
                native_record_id=str(file_event["record_id"]),
                timestamp=file_time,
                host_id=self.host_id,
                boot_id=file_event.get("verified_boot_id"),
                digest=digest,
                provenance=(
                    "Windows Security Event Log collected by UASCollector"
                ),

                collector_id=file_event.get(
                    "collector_id", self.collector_id
                ),
                collection_key_id=file_event.get(
                    "collection_key_id",
                    self.collection_key_id,
                ),
                collector_manifest=manifest,
                collector_signature=signature,
                collector_algorithm=algorithm,

                raw_event_xml=raw_xml,
                provider_name=file_event.get("provider_name"),
                channel=file_event.get("channel"),
                computer_name=file_event.get("computer"),
                event_version=file_event.get("event_version"),
                process_id=file_event.get("process_id"),
                process_name=file_event.get("process_name"),

                file_path=file_event.get("object_name"),
                object_identity=None,
                event_type=(
                    "WRITE_ACCESS" if has_write_access else None
                ),
                operation_successful=False,

                access_mask=access_value,
                handle_id=file_event.get("handle_id"),
                observed_access_types=self.classify_access_rights(
                    access_mask
                ),

                principal_id=subject_sid,
                username=file_event.get("subject_username"),
                domain=file_event.get("subject_domain"),
                account_type="UNKNOWN",

                login_principal_id=(
                    matching_login.get("target_sid")
                    if matching_login else None
                ),
                login_username=(
                    matching_login.get("target_username")
                    if matching_login else None
                ),

                login_evidence_id=(
                    f"WIN-{matching_login['record_id']}"
                    if matching_login else None
                ),
                session_id=logon_id,
                session_type=(
                    "WINDOWS_LOGON" if matching_login else None
                ),
                coverage_gaps=[],
            )

            if not record.observed_access_types:
                record.coverage_gaps.append(
                    "No supported filesystem access right was identified"
                )

            if matching_login is None:
                record.coverage_gaps.append(
                    "Matching Windows logon event was not found"
                )

            if not digest:
                record.coverage_gaps.append(
                    "SHA-256 evidence digest could not be generated"
                )

            if not raw_xml:
                record.coverage_gaps.append(
                    "Original Windows event XML is missing"
                )

            if not manifest or not signature:
                record.coverage_gaps.append(
                    "Independent collector attestation is missing"
                )

            results.append(record)

        for deletion in events:
            if str(deletion.get("event_id")) != "4660":
                continue

            matched = self._match_deletion(deletion, file_events)

            if matched is None:
                continue

            for record in results:
                if record.native_record_id != str(matched["record_id"]):
                    continue

                record.event_type = "DELETED"
                record.operation_successful = False
                record.correlation_id = (
                    f"WIN-{deletion['record_id']}"
                )
                record.coverage_gaps.append(
                    "Windows deletion correlation observed; "
                    "verified boot identity and supporting evidence "
                    "binding are required before actor verification"
                )

        return results

    @staticmethod
    def _parse_time(value: str) -> datetime:
        result = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if (
            result.tzinfo is None
            or result.utcoffset().total_seconds() != 0
        ):
            raise ValueError(
                "Windows event timestamp must be UTC"
            )

        return result.astimezone(timezone.utc)
