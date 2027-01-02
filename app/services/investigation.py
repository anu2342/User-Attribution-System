import csv
import json
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath
from app.adapters.usn_journal import USNJournalParser
from app.evidence.usn_archive import load_usn_batches

from app.evidence.provider import (
    EvidenceNotFoundError,
    NormalizedEvidenceRecord,
    ObjectIdentity,
)
from app.services.correlation import correlate_evidence
from app.services.attribution import (
    determine_attribution,
    matches_windows_access_candidate,
)
from app.services.evidence_validation import EvidenceValidator
from app.security.evidence_signing import SignedEvidenceManifest


DEFAULT_WINDOW_SECONDS = 300

USN_EVIDENCE_PATH = Path(
    r"C:\ProgramData\UAS-USN-Collector\evidence\usn_signed_evidence.json"
)


def load_usn_evidence(
    request,
    security_service,
    validator,
    start_time,
    end_time,
):
    """
    Load and independently validate signed USN evidence.

    USN evidence corroborates filesystem data changes.
    It is never used to identify the actor.
    """

    limitations = []
    verified_records = []
    bound_rename_records = []
    rename_evidence = {}

    if security_service is None:
        limitations.append(
            "USN evidence could not be independently validated "
            "because the security service is unavailable."
        )
        return verified_records, limitations

    usn_records, archive_limitations = load_usn_batches(
        USN_EVIDENCE_PATH, start_time, end_time,
        registry=security_service.collector_registry,
        host_id=request.host_id,
    )
    limitations.extend(archive_limitations)

    if not usn_records:
        return verified_records, limitations

    validated_identities = {}

    target_filenames = {
        PureWindowsPath(request.file_path).name.casefold()
    }

    if request.previous_path:
        target_filenames.add(
            PureWindowsPath(request.previous_path).name.casefold()
        )

    for item in usn_records:

        if not isinstance(item, dict):
            continue

        filename = item.get("filename")

        if not isinstance(filename, str):
            continue

        is_rename = request.event_type.value == "RENAMED"

        if not is_rename and filename.casefold() not in target_filenames:
            continue

        try:
            operations = USNJournalParser.validate_signed_fields(item)

            is_rename = request.event_type.value == "RENAMED"

            if is_rename:
                if not set(operations).intersection(
                    {"RENAME_OLD_NAME", "RENAME_NEW_NAME"}
                ):
                    continue
            elif request.event_type.value not in operations:
                continue

            timestamp = datetime.fromisoformat(
                item["timestamp"]
            )

            evidence_id = item["evidence_id"]
            collector_id = item["collector_id"]
            manifest_data = item["collector_manifest"]
            signature = item["collector_signature"]
            algorithm = item["collector_algorithm"]

            if not isinstance(manifest_data, dict):
                raise ValueError("Invalid collector manifest")

            signed_manifest = SignedEvidenceManifest(
                manifest=manifest_data,
                signature=signature,
                algorithm=algorithm,
            )

            record = NormalizedEvidenceRecord(
                evidence_id=evidence_id,
                source="WINDOWS_USN_JOURNAL",
                native_record_id=str(item["usn"]),
                timestamp=timestamp,
                host_id=manifest_data["host_id"],
                boot_id=None,
                digest=item["digest"],
                provenance=manifest_data["provenance"],
                collector_id=collector_id,
                integrity_verified=False,
                collector_manifest=manifest_data,
                collector_signature=signature,
                collector_algorithm=algorithm,
                raw_event_data=item["raw_event_data"],
                file_path=None,
                event_type=None,
                operation_successful=False,
                principal_id=None,
                username=None,
                session_id=None,
            )

            if record.host_id != request.host_id:
                continue

            if timestamp < start_time or timestamp > end_time:
                continue

            security_service.signed_manifests[
                evidence_id
            ] = signed_manifest

            validation = validator.validate(record)

            if not validation.valid or not validation.independent_source_trusted:
                limitations.append(
                    f"USN evidence {evidence_id} failed validation: "
                    + "; ".join(validation.reasons)
                )
                continue

            identity = None

            if is_rename or collector_id == "UAS-USN-COLLECTOR-V2":
                identity = USNJournalParser.validate_bound_identity(item)

                if request.file_identity is not None:
                    requested = request.file_identity

                    if (
                        requested.volume_id is not None
                        and requested.volume_id != identity["volume_id"]
                    ):
                        continue

                    if (
                        requested.object_id is not None
                        and requested.object_id != identity["file_reference_id"]
                    ):
                        continue

            # Overlapping captures can sign the same native
            # record with different capture boundaries.
            # Deduplicate only after signature and scope validation.
            fingerprint = (
                record.host_id,
                record.native_record_id,
                record.digest,
                record.timestamp,
                record.collector_id,
                manifest_data.get("volume_id"),
                manifest_data.get("journal_id"),
                manifest_data.get("file_reference_id"),
                manifest_data.get("parent_reference_id"),
            )

            if record.evidence_id in validated_identities:
                if validated_identities[record.evidence_id] != fingerprint:
                    limitations.append(
                        "Conflicting validated USN evidence identity."
                    )
                    return [], limitations

                continue

            validated_identities[record.evidence_id] = fingerprint

            record.integrity_verified = True
            record.independent_source_trusted = (
                validation.independent_source_trusted
            )
            record.coverage_gaps.append(
                "USN filename match does not establish full path or object identity."
            )
            if is_rename:
                if request.file_identity is None:
                    limitations.append(
                        "USN rename requires requested volume and object identity."
                    )
                    continue

                if (
                    request.file_identity.volume_id != identity["volume_id"]
                    or request.file_identity.object_id
                    != identity["file_reference_id"]
                ):
                    continue

                if record.evidence_id in rename_evidence:
                    limitations.append(
                        "Duplicate USN rename evidence ID encountered."
                    )
                    return [], limitations

                bound_rename_records.append(identity)
                rename_evidence[record.evidence_id] = record
            else:
                verified_records.append(record)

        except (KeyError, TypeError, ValueError, csv.Error) as exc:
            limitations.append(
                f"Invalid USN evidence record: {exc}"
            )

    if request.event_type.value == "RENAMED":
        old_name = PureWindowsPath(request.previous_path).name.casefold()
        new_name = PureWindowsPath(request.file_path).name.casefold()

        pairs = USNJournalParser.pair_rename_records(
            bound_rename_records
        )

        matches = [
            pair for pair in pairs
            if pair["old"]["filename"].casefold() == old_name
            and pair["new"]["filename"].casefold() == new_name
        ]

        if len(matches) == 1 and len(pairs) == 1:
            verified_records.extend(
                rename_evidence[evidence_id]
                for evidence_id in matches[0]["evidence_ids"]
            )
            limitations.append(
                "Signed USN rename pair matches the requested NTFS "
                "object identity; full directory paths and actor "
                "identity remain independently unverified."
            )
        elif len(matches) > 1 or len(pairs) > 1:
            limitations.append(
                "Ambiguous USN rename evidence; no pair selected."
            )
        else:
            limitations.append(
                "No matching independently validated USN rename pair."
            )

    return verified_records, limitations


async def investigate_event(
    request,
    evidence_provider,
    security_service=None,
):
    """
    Collect, scope-check, and validate evidence.

    Windows Security evidence is used for actor attribution.
    Independently validated USN evidence corroborates
    filesystem data changes only.
    """

    limitations = []
    records = []

    if security_service is not None:
        validator = EvidenceValidator(
            trusted_public_key_pem=security_service.public_key_pem,
            signed_manifests=security_service.signed_manifests,
            collector_registry=security_service.collector_registry,
        )
    else:
        validator = EvidenceValidator()

    if request.process_attribution_id is not None:
        limitations.append(
            "PAS reference was supplied but could not be independently "
            "resolved and bound to the requested host and event."
        )

    detected_at = request.detected_at

    if request.change_window is not None:
        start_time = request.change_window.start_at
        end_time = request.change_window.end_at
    else:
        start_time = detected_at - timedelta(
            seconds=DEFAULT_WINDOW_SECONDS
        )
        end_time = detected_at + timedelta(
            seconds=DEFAULT_WINDOW_SECONDS
        )

        limitations.append(
            "Default five-minute investigation window used."
        )

    object_identity = None

    if request.file_identity is not None:
        object_identity = ObjectIdentity(
            volume_id=request.file_identity.volume_id,
            object_id=request.file_identity.object_id,
        )

    # Resolve explicitly referenced evidence.
    for reference in request.evidence_refs:
        try:
            record = await evidence_provider.resolve(
                request.host_id,
                reference.evidence_id,
            )

            if record.host_id != request.host_id:
                limitations.append(
                    f"Evidence {reference.evidence_id} belongs to another host."
                )
                continue

            records.append(record)

        except EvidenceNotFoundError:
            limitations.append(
                f"Evidence {reference.evidence_id} was not found."
            )

    # Query evidence for current and previous paths.
    paths_to_search = [request.file_path]

    if request.previous_path:
        paths_to_search.append(request.previous_path)

    for path in paths_to_search:
        queried_records = await evidence_provider.query(
            host_id=request.host_id,
            time_window=(start_time, end_time),
            object_identity=object_identity,
            path=path,
        )

        for record in queried_records:
            if record.host_id == request.host_id:
                records.append(record)

    records = correlate_evidence(records)

    # USN evidence is Windows-specific.
    usn_records = []

    if request.os.value.upper() == "WINDOWS":
        usn_records, usn_limitations = load_usn_evidence(
            request=request,
            security_service=security_service,
            validator=validator,
            start_time=start_time,
            end_time=end_time,
        )
        limitations.extend(usn_limitations)

    if usn_records:
        limitations.append(
            f"{len(usn_records)} independently validated USN record(s) "
            "provide filename-level operation evidence only. USN evidence does not "
            "identify the account or process responsible."
        )

    # Only Windows Security evidence enters this collection.
    matching_records = []

    for record in records:

        operation_time = record.operation_timestamp or record.timestamp

        if operation_time < start_time or operation_time > end_time:
            continue

        if record.host_id != request.host_id:
            continue

        is_auth_evidence = (
            getattr(record, "event_type", None) is None
            and getattr(record, "session_id", None) is not None
            and not record.file_path
            and not record.observed_access_types
        )

        # Windows access evidence is candidate-only.
        # It must never establish a successful operation.
        if matches_windows_access_candidate(
            record, request.event_type.value
        ):
            if request.os.value != "WINDOWS":
                continue

            if not record.file_path or not record.boot_id:
                continue

            expected_path = (
                request.previous_path
                if request.event_type.value == "RENAMED"
                else request.file_path
            )

            if PureWindowsPath(record.file_path) != PureWindowsPath(
                expected_path
            ):
                continue

            if (
                object_identity is not None
                and record.object_identity is not None
                and record.object_identity != object_identity
            ):
                continue

            validation = validator.validate(record)

            if not (
                validation.valid
                and validation.independent_source_trusted
            ):
                continue

            record.integrity_verified = True
            record.digest_verified = validation.digest_verified
            record.manifest_verified = validation.manifest_verified
            record.collector_registered = validation.collector_registered
            record.signature_verified = validation.signature_verified
            record.independent_source_trusted = True

            limitations.append(
                f"Evidence {record.evidence_id} identifies an account "
                "that exercised a relevant access right, but does not "
                "prove that the account completed the requested operation."
            )

            if object_identity is not None and record.object_identity is None:
                limitations.append(
                    "Windows access candidate is path-scoped only; "
                    "its NTFS object identity is independently unverified."
                )

            matching_records.append(record)
            continue

        if not is_auth_evidence:

            if (
                request.event_type.value == "MODIFIED"
                and record.event_type == "WRITE_ACCESS"
            ):
                if object_identity is not None:
                    if record.object_identity != object_identity:
                        continue
                elif record.file_path not in set(paths_to_search):
                    continue

                limitations.append(
                    f"Evidence {record.evidence_id} indicates write access, "
                    "but does not independently confirm file modification."
                )

                validation = validator.validate(record)
                record.integrity_verified = validation.valid
                record.digest_verified = validation.digest_verified
                record.manifest_verified = validation.manifest_verified
                record.collector_registered = validation.collector_registered
                record.signature_verified = validation.signature_verified
                record.independent_source_trusted = (
                    validation.independent_source_trusted
                )


                if not validation.valid:
                    limitations.append(
                        f"Evidence {record.evidence_id} failed validation: "
                        + "; ".join(validation.reasons)
                    )

                matching_records.append(record)
                continue

            if record.event_type != request.event_type.value:
                continue

            if not record.operation_successful:
                if not (
                    record.source == "WINDOWS_SECURITY"
                    and record.event_type == "DELETED"
                    and record.correlation_id
                ):
                    continue

            if request.event_type.value == "RENAMED":
                if record.file_path != request.file_path:
                    continue

                if record.previous_path != request.previous_path:
                    continue

                if (
                    object_identity is not None
                    and record.object_identity != object_identity
                ):
                    continue

            elif object_identity is not None:
                if record.object_identity != object_identity:
                    continue
            else:
                if record.file_path not in set(paths_to_search):
                    continue

        validation = validator.validate(record)
        record.integrity_verified = validation.valid
        record.digest_verified = validation.digest_verified
        record.manifest_verified = validation.manifest_verified
        record.collector_registered = validation.collector_registered
        record.signature_verified = validation.signature_verified
        record.independent_source_trusted = (
            validation.independent_source_trusted
        )

        print(
            "UAS_VALIDATION_DEBUG:",
            record.evidence_id,
            validation.digest_verified,
            validation.manifest_verified,
            validation.collector_registered,
            validation.signature_verified,
            validation.independent_source_trusted,
            validation.reasons,
        )

        if not validation.valid:
            limitations.append(
                f"Evidence {record.evidence_id} failed validation: "
                + "; ".join(validation.reasons)
            )

        matching_records.append(record)

    for record in matching_records:
        limitations.extend(record.coverage_gaps)

    # USN records are deliberately excluded from actor attribution.
    result = determine_attribution(
        matching_records,
        request.event_type.value,
    )

    # Include both Windows and validated USN evidence IDs.
    all_evidence_ids = (
        result.get("evidence_ids", [])
        + [record.evidence_id for record in matching_records]
        + [record.evidence_id for record in usn_records]
    )

    result["evidence_ids"] = sorted(
        set(all_evidence_ids)
    )

    supporting_ids = {
        evidence_id
        for record in matching_records
        if record.integrity_verified
        and record.independent_source_trusted
        for evidence_id in record.verified_supporting_evidence_ids
    }

    result["evidence_ids"] = sorted(
        set(result["evidence_ids"]) | supporting_ids
    )

    actor_ids = (result.get("actor") or {}).get("evidence_ids", [])

    result["independent_source_trusted"] = (
        result.get("attribution_status") == "VERIFIED"
        and bool(actor_ids)
        and all(
            any(
                (
                    record.evidence_id == evidence_id
                    or evidence_id in record.verified_supporting_evidence_ids
                )
                and record.integrity_verified
                and record.independent_source_trusted
                for record in matching_records
            )
            for evidence_id in actor_ids
        )
    )

    result["event_id"] = request.event_id
    result["host_id"] = request.host_id
    result["event_type"] = request.event_type.value

    result["evidence_count"] = len(result["evidence_ids"])

    result["limitations"] = sorted(
        set(
            result.get("limitations", []) + limitations
        )
    )

    return result
