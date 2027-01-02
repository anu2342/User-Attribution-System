
import json
import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path

from app.adapters.windows import WindowsSecurityAdapter
from app.evidence.provider import EvidenceNotFoundError
from app.config import settings
from app.security.evidence_signing import SignedEvidenceManifest
from app.security.logging_config import logger


class WindowsEvidenceProvider:
    MAX_OUTPUT_BYTES = 64 * 1024 * 1024
    MAX_OUTPUT_RECORDS = 11000


    def __init__(
        self,
        host_id,
        boot_id=None,
        security_service=None,
        max_events=100,
        correlation_hours=168,
    ):
        self.host_id = host_id
        self.security_service = security_service
        self.max_events = max_events
        self.correlation_hours = correlation_hours

        self.adapter = WindowsSecurityAdapter(
            host_id=host_id,
            boot_id=boot_id,
            collector_id=settings.collector_id,
            collection_key_id=settings.collection_key_id,
        )

        self.output_path = Path(
            r"C:\Users\UASCollector\AppData\Local\UAS\collector_output.json"
        )

        self._records = None

    @staticmethod
    def _bind_xml_fields(event):
        raw = event.get("raw_xml")
        if not isinstance(raw, str) or not raw:
            raise ValueError("Original Windows XML is missing")

        root = ET.fromstring(raw)
        for element in root.iter():
            element.tag = element.tag.rsplit("}", 1)[-1]

        system = root.find("System")
        if system is None:
            raise ValueError("Windows XML System section is missing")

        data = {}
        for item in root.findall("EventData/Data"):
            name = item.get("Name")
            if name in data:
                raise ValueError("Duplicate Windows XML field")
            data[name] = item.text

        result = {
            key: event.get(key)
            for key in (
                "raw_xml", "collector_manifest",
                "collector_signature", "collector_algorithm",
                "collector_id", "collection_key_id",
            )
        }

        result.update({
            "event_id": system.findtext("EventID"),
            "record_id": system.findtext("EventRecordID"),
            "computer": system.findtext("Computer"),
            "channel": system.findtext("Channel"),
            "event_version": system.findtext("Version"),
        })

        created = system.find("TimeCreated")
        provider = system.find("Provider")

        result["timestamp"] = (
            created.get("SystemTime") if created is not None else None
        )
        result["provider_name"] = (
            provider.get("Name") if provider is not None else None
        )

        if (
            not result["record_id"]
            or not result["timestamp"]
            or result["channel"] != "Security"
            or result["provider_name"]
                != "Microsoft-Windows-Security-Auditing"
        ):
            raise ValueError("Invalid Windows Security XML identity")

        fields = {
            "subject_sid": "SubjectUserSid",
            "subject_username": "SubjectUserName",
            "subject_domain": "SubjectDomainName",
            "subject_logon_id": "SubjectLogonId",
            "object_name": "ObjectName",
            "object_type": "ObjectType",
            "access_mask": "AccessMask",
            "handle_id": "HandleId",
            "process_id": "ProcessId",
            "process_name": "ProcessName",
            "target_sid": "TargetUserSid",
            "target_username": "TargetUserName",
            "target_domain": "TargetDomainName",
            "target_logon_id": "TargetLogonId",
            "logon_type": "LogonType",
        }

        for key, name in fields.items():
            result[key] = data.get(name)

        return result

    def _verify_original_event(self, event, signed_manifests):
        if self.security_service is None:
            raise RuntimeError(
                "Independent collector verification is not configured"
            )

        evidence_id = f"WIN-{event['record_id']}"
        signed = signed_manifests.get(evidence_id)

        if signed is None:
            raise ValueError("Original event signed manifest is missing")

        digest = hashlib.sha256(
            event["raw_xml"].encode("utf-8")
        ).hexdigest()

        expected = {
            "evidence_id": evidence_id,
            "source": "WINDOWS_SECURITY",
            "native_record_id": str(event["record_id"]),
            "host_id": self.host_id,
            "digest": digest,
            "timestamp": self.adapter._parse_time(
                event["timestamp"]
            ).isoformat(),
            "collector_id": event["collector_id"],
        }

        for field, value in expected.items():
            if signed.manifest.get(field) != value:
                raise ValueError(
                    f"Original event manifest mismatch: {field}"
                )

        trust = self.security_service.collector_registry.verify_collector(
            collector_id=event["collector_id"],
            host_id=self.host_id,
            signed_manifest=signed,
        )

        if not trust.trusted:
            raise ValueError(
                "Original Windows event signature is not trusted"
            )

    def _load_records(self):
        if self._records is not None:
            return self._records

        if not self.output_path.is_file():
            raise RuntimeError(
                f"Independent collector output not found: {self.output_path}"
            )

        try:
            with self.output_path.open("rb") as file:
                payload = file.read(self.MAX_OUTPUT_BYTES + 1)

            if len(payload) > self.MAX_OUTPUT_BYTES:
                raise RuntimeError("Windows collector output exceeds size limit")

            events = json.loads(payload.decode("utf-8"))

        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.error("Unable to read collector output: %s", str(exc))
            raise RuntimeError(
                "Unable to read independent Windows collector output"
            ) from exc

        if not isinstance(events, list):
            raise RuntimeError(
                "Independent collector output must be a JSON list"
            )

        if not events:
            return []

        if len(events) > self.MAX_OUTPUT_RECORDS:
            raise RuntimeError("Windows collector record limit exceeded")

        signed_manifests = {}

        for event in events:
            if not isinstance(event, dict):
                raise RuntimeError("Invalid collector event record")

            manifest = event.get("collector_manifest")
            signature = event.get("collector_signature")
            algorithm = event.get("collector_algorithm")

            if not isinstance(manifest, dict) or not signature:
                raise RuntimeError(
                    "Collector evidence is missing its signed manifest or signature"
                )

            if algorithm != "Ed25519":
                raise RuntimeError(
                    "Unsupported collector signature algorithm"
                )

            if event.get("collector_id") != settings.collector_id:
                raise RuntimeError(
                    "Collector identity does not match configured identity"
                )

            if event.get("collection_key_id") != settings.collection_key_id:
                raise RuntimeError(
                    "Collector key ID does not match configured key ID"
                )

            evidence_id = manifest.get("evidence_id")

            if not isinstance(evidence_id, str) or not evidence_id:
                raise RuntimeError(
                    "Collector manifest has no valid evidence ID"
                )

            if evidence_id in signed_manifests:
                raise RuntimeError(
                    f"Duplicate signed manifest: {evidence_id}"
                )

            signed_manifests[evidence_id] = SignedEvidenceManifest(
                manifest=manifest,
                signature=signature,
                algorithm=algorithm,
            )

        try:
            events = [
                self._bind_xml_fields(event)
                for event in events
            ]
            for event in events:
                self._verify_original_event(event, signed_manifests)

            for event in events:
                signed = signed_manifests[f"WIN-{event['record_id']}"]
                boot = signed.manifest.get("boot_started_at")

                event["verified_boot_id"] = None

                if boot is not None:
                    if signed.manifest.get("boot_identity_source") != (
                        "Win32_OperatingSystem.LastBootUpTime"
                    ):
                        raise ValueError("Invalid boot identity source")

                    boot_time = self.adapter._parse_time(boot)
                    event_time = self.adapter._parse_time(event["timestamp"])

                    if boot_time > event_time:
                        raise ValueError("Event predates signed boot identity")

                    event["verified_boot_id"] = (
                        f"{self.host_id}:{boot_time.isoformat()}"
                    )

            records = self.adapter.normalize(events)

            verified_deletions = {
                f"WIN-{event['record_id']}"
                for event in events
                if str(event.get("event_id")) == "4660"
            }

            events_by_id = {
                f"WIN-{event['record_id']}": event
                for event in events
            }

            for record in records:
                if (
                    record.event_type == "DELETED"
                    and record.correlation_id in verified_deletions
                ):
                    record.verified_supporting_evidence_ids = [
                        record.correlation_id
                    ]

                    deletion = events_by_id[record.correlation_id]
                    record.operation_timestamp = self.adapter._parse_time(
                        deletion["timestamp"]
                    )

                    if (
                        record.boot_id
                        and record.boot_id == deletion["verified_boot_id"]
                    ):
                        record.operation_successful = True
                        record.coverage_gaps = [
                            gap for gap in record.coverage_gaps
                            if not gap.startswith(
                                "Windows deletion correlation observed;"
                            )
                            and gap != (
                                "No supported write-access right was identified"
                            )
                        ]
        except Exception as exc:
            logger.exception(
                "Failed to normalize independent collector evidence"
            )
            raise RuntimeError(
                "Unable to normalize independent collector evidence"
            ) from exc

        record_ids = {record.evidence_id for record in records}

        if len(record_ids) != len(records):
            raise RuntimeError(
                "Normalized collector evidence contains duplicate IDs"
            )

        missing_manifests = record_ids - set(signed_manifests)

        if missing_manifests:
            raise RuntimeError(
                "Some normalized evidence records have no matching signed manifest"
            )

        if self.security_service is not None:
            self.security_service.signed_manifests.update(
                signed_manifests
            )

        self._records = records

        logger.info(
            "Loaded %s collector records and %s original signed manifests",
            len(records),
            len(signed_manifests),
        )

        return records

    async def resolve(self, host_id, evidence_id):
        if host_id != self.host_id:
            raise EvidenceNotFoundError(
                "Evidence host does not match provider host"
            )

        for record in self._load_records():
            if record.evidence_id == evidence_id:
                return record

        raise EvidenceNotFoundError(
            f"Evidence not found: {evidence_id}"
        )

    async def query(
        self,
        host_id,
        time_window,
        object_identity,
        path,
    ):
        if host_id != self.host_id:
            return []

        records = self._load_records()
        start, end = time_window

        return [
            record
            for record in records
            if (
                start <= (record.operation_timestamp or record.timestamp) <= end
                and (
                    path is None
                    or record.file_path == path
                )
            )
        ]
