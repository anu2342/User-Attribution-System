
import json
from datetime import datetime, timedelta
from pathlib import Path

from app.evidence.provider import (
    EvidenceNotFoundError,
    NormalizedEvidenceRecord,
    ObjectIdentity,
)
from app.services.correlation import correlate_evidence
from app.services.attribution import determine_attribution
from app.services.evidence_validation import EvidenceValidator
from app.security.evidence_signing import SignedEvidenceManifest


DEFAULT_WINDOW_SECONDS = 300

USN_EVIDENCE_PATH = Path(
    r"C:\UAS_Demo\usn_signed_evidence.json"
)


def load_usn_evidence(
    request,
    security_service,
    validator,
    start_time,
    end_time,
):
    """
    Load and independently validate signed Windows USN evidence.

    USN evidence corroborates filesystem data changes.
    It is never used to identify the actor.
    """

    limitations = []
    verified_records = []

    if security_service is None:
        limitations.append(
            "USN evidence could not be independently validated "
            "because the security service is unavailable."
        )
        return verified_records, limitations

    if not USN_EVIDENCE_PATH.is_file():
        limitations.append(
            "Signed USN evidence file was not found."
        )
        return verified_records, limitations

    try:
        with USN_EVIDENCE_PATH.open(
            "r",
            encoding="utf-8",
        ) as file:
            usn_records = json.load(file)

    except (OSError, json.JSONDecodeError) as exc:
        limitations.append(
            f"Could not load signed USN evidence: {exc}"
        )
        return verified_records, limitations

    if not isinstance(usn_records, list):
        limitations.append(
            "Signed USN evidence file has an invalid format."
        )
        return verified_records, limitations

    target_filenames = {
        Path(request.file_path).name.casefold()
    }

    if request.previous_path:
        target_filenames.add(
            Path(request.previous_path).name.casefold()
        )

    for item in usn_records:

        if not isinstance(item, dict):
            continue

        if item.get("filename", "").casefold() not in target_filenames:
            continue

        try:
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
                independent_source_trusted=False,
                collector_manifest=manifest_data,
                collector_signature=signature,
                collector_algorithm=algorithm,
                raw_event_data=item["raw_event_data"],
                file_path=request.file_path,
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

            print(
                "UAS_USN_VALIDATION:",
                evidence_id,
                validation.digest_verified,
                validation.manifest_verified,
                validation.collector_registered,
                validation.signature_verified,
                validation.independent_source_trusted,
                validation.reasons,
            )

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
                    f"USN evidence {evidence_id} failed validation: "
                    + "; ".join(validation.reasons)
                )
                continue

            verified_records.append(record)

        except (KeyError, TypeError, ValueError) as exc:
            limitations.append(
                f"Invalid USN evidence record: {exc}"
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
    Independently validated Windows USN evidence corroborates
    filesystem data changes only.

    Linux investigations do not require Windows USN evidence.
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

    # Windows USN evidence is Windows-specific.
    # Linux investigations must not receive a Windows USN limitation.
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
            "corroborate filesystem data changes. USN evidence does not "
            "identify the account or process responsible."
        )

    # Only OS audit/security evidence enters actor attribution.
    matching_records = []

    for record in records:

        if record.timestamp < start_time or record.timestamp > end_time:
            continue

        if record.host_id != request.host_id:
            continue

        is_auth_evidence = (
            getattr(record, "event_type", None) is None
            and getattr(record, "session_id", None) is not None
        )

        if not is_auth_evidence:

            if (
                request.event_type.value == "MODIFIED"
                and record.event_type == "WRITE_ACCESS"
            ):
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
                continue

            if record.event_type != request.event_type.value:
                continue

            if not record.operation_successful:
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

    # Include both OS audit/security and validated USN evidence IDs.
    all_evidence_ids = (
        result.get("evidence_ids", [])
        + [record.evidence_id for record in matching_records]
        + [record.evidence_id for record in usn_records]
    )

    result["evidence_ids"] = sorted(
        set(all_evidence_ids)
    )

    result["event_id"] = request.event_id
    result["host_id"] = request.host_id
    result["event_type"] = request.event_type.value

    result["evidence_count"] = (
        len(set(
            record.evidence_id for record in matching_records
        ))
        + len(set(
            record.evidence_id for record in usn_records
        ) - set(
            record.evidence_id for record in matching_records
        ))
    )

    result["limitations"] = sorted(
        set(
            result.get("limitations", []) + limitations
        )
    )

    all_evidence_records = matching_records + usn_records

    result["independent_source_trusted"] = (
        bool(all_evidence_records)
        and all(
            record.independent_source_trusted
            for record in all_evidence_records
        )
    )

    return result

import json
from datetime import datetime, timedelta
from pathlib import Path

from app.evidence.provider import (
    EvidenceNotFoundError,
    NormalizedEvidenceRecord,
    ObjectIdentity,
)
from app.services.correlation import correlate_evidence
from app.services.attribution import determine_attribution
from app.services.evidence_validation import EvidenceValidator
from app.security.evidence_signing import SignedEvidenceManifest


DEFAULT_WINDOW_SECONDS = 300

USN_EVIDENCE_PATH = Path(
    r"C:\UAS_Demo\usn_signed_evidence.json"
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

    if security_service is None:
        limitations.append(
            "USN evidence could not be independently validated "
            "because the security service is unavailable."
        )
        return verified_records, limitations

    if not USN_EVIDENCE_PATH.is_file():
        limitations.append(
            "Signed USN evidence file was not found."
        )
        return verified_records, limitations

    try:
        with USN_EVIDENCE_PATH.open(
            "r",
            encoding="utf-8",
        ) as file:
            usn_records = json.load(file)

    except (OSError, json.JSONDecodeError) as exc:
        limitations.append(
            f"Could not load signed USN evidence: {exc}"
        )
        return verified_records, limitations

    if not isinstance(usn_records, list):
        limitations.append(
            "Signed USN evidence file has an invalid format."
        )
        return verified_records, limitations

    target_filenames = {
        Path(request.file_path).name.casefold()
    }

    if request.previous_path:
        target_filenames.add(
            Path(request.previous_path).name.casefold()
        )

    for item in usn_records:

        if not isinstance(item, dict):
            continue

        if item.get("filename", "").casefold() not in target_filenames:
            continue

        try:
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
                file_path=request.file_path,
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

            print(
                "UAS_USN_VALIDATION:",
                evidence_id,
                validation.digest_verified,
                validation.manifest_verified,
                validation.collector_registered,
                validation.signature_verified,
                validation.independent_source_trusted,
                validation.reasons,
            )

            if not validation.valid:
                limitations.append(
                    f"USN evidence {evidence_id} failed validation: "
                    + "; ".join(validation.reasons)
                )
                continue

            record.integrity_verified = True
            verified_records.append(record)

        except (KeyError, TypeError, ValueError) as exc:
            limitations.append(
                f"Invalid USN evidence record: {exc}"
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
            "corroborate filesystem data changes. USN evidence does not "
            "identify the account or process responsible."
        )

    # Only Windows Security evidence enters this collection.
    matching_records = []

    for record in records:

        if record.timestamp < start_time or record.timestamp > end_time:
            continue

        if record.host_id != request.host_id:
            continue

        is_auth_evidence = (
            getattr(record, "event_type", None) is None
            and getattr(record, "session_id", None) is not None
        )

        if not is_auth_evidence:

            if (
                request.event_type.value == "MODIFIED"
                and record.event_type == "WRITE_ACCESS"
            ):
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
                continue

            if record.event_type != request.event_type.value:
                continue

            if not record.operation_successful:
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

    result["event_id"] = request.event_id
    result["host_id"] = request.host_id
    result["event_type"] = request.event_type.value

    result["evidence_count"] = (
        len(set(
            record.evidence_id for record in matching_records
        ))
        + len(set(
            record.evidence_id for record in usn_records
        ) - set(
            record.evidence_id for record in matching_records
        ))
    )

    result["limitations"] = sorted(
        set(
            result.get("limitations", []) + limitations
        )
    )

    return result
