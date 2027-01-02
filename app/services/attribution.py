
from app.evidence.provider import NormalizedEvidenceRecord


def build_identity(record, is_login=False):
    if is_login:
        principal_id = record.login_principal_id
        username = record.login_username
    else:
        principal_id = record.principal_id
        username = record.username

    if principal_id is None or username is None:
        return None

    return {
        "principal_id": principal_id,
        "username": username,
        "domain": record.domain,
        "account_type": record.account_type,
        "evidence_ids": sorted({
            record.evidence_id,
            *(
                [record.login_evidence_id]
                if is_login and record.login_evidence_id
                else record.verified_supporting_evidence_ids
                if not is_login
                else []
            ),
        }),
    }


def is_trusted_evidence(record):
    provenance = getattr(record, "provenance", None)

    return (
        getattr(record, "integrity_verified", False) is True
        and getattr(record, "independent_source_trusted", False) is True
        and record.source not in {
            "SYNTHETIC_TEST_FIXTURE",
            "LINUX_AUDIT",
        }
        and bool(provenance)
        and bool(provenance.strip())
        and not provenance.strip().lower().startswith("synthetic")
    )


def get_process_evidence(records):
    """Return process details and trust-validation results."""
    return [
        {
            "process_id": record.process_id,
            "process_name": record.process_name,
            "evidence_id": record.evidence_id,
            "integrity_verified": getattr(record, "integrity_verified", False),
            "digest_verified": getattr(record, "digest_verified", False),
            "manifest_verified": getattr(record, "manifest_verified", False),
            "collector_registered": getattr(record, "collector_registered", False),
            "signature_verified": getattr(record, "signature_verified", False),
            "independent_source_trusted": getattr(
                record, "independent_source_trusted", False
            ),
        }
        for record in records
        if record.process_id or record.process_name
    ]


def matches_windows_access_candidate(record, expected_event_type):
    if record.source != "WINDOWS_SECURITY":
        return False

    if record.operation_successful:
        return False

    if record.event_type == "DELETED":
        return False

    rights = set(record.observed_access_types or [])

    expected_rights = {
        "CREATED": {"WRITE_DATA", "APPEND_DATA"},
        "MODIFIED": {"WRITE_DATA", "APPEND_DATA"},
        "METADATA_CHANGED": {
            "WRITE_ATTRIBUTES",
            "WRITE_EXTENDED_ATTRIBUTES",
            "WRITE_DAC",
            "WRITE_OWNER",
        },
        "RENAMED": {"DELETE_ACCESS"},
    }

    return bool(
        rights.intersection(
            expected_rights.get(expected_event_type, set())
        )
    )


def determine_attribution(
    records: list[NormalizedEvidenceRecord],
    expected_event_type: str,
) -> dict:

    operation_records = [
        record for record in records
        if (
            record.event_type == expected_event_type
            or (
                expected_event_type == "MODIFIED"
                and record.event_type == "WRITE_ACCESS"
            )
            or matches_windows_access_candidate(
                record, expected_event_type
            )
        )
    ]

    if not operation_records:
        return {
            "attribution_status": "UNKNOWN",
            "actor": None,
            "login_account": None,
            "session": None,
            "candidates": [],
            "process_evidence": [],
            "evidence_ids": sorted({
                record.evidence_id
                for record in records
                if record.evidence_id
            }),
            "limitations": [
                "No matching file operation evidence found."
            ],
        }

    trusted_operations = [
        record for record in operation_records
        if (
            is_trusted_evidence(record)
            and record.operation_successful is True
            and record.event_type == expected_event_type
        )
    ]

    # Report observed identity and process evidence without
    # claiming that a successful modification was established.
    if not trusted_operations:
        candidates = []
        grouped = {}

        for record in operation_records:
            identity = build_identity(record)

            if identity is None:
                continue

            grouped.setdefault(
                identity["principal_id"], []
            ).append((record, identity))

        for principal_records in grouped.values():
            _, identity = principal_records[0]

            evidence_ids = sorted({
                record.evidence_id
                for record, _ in principal_records
            })

            candidate_records = [
                record for record, _ in principal_records
            ]

            independently_trusted = all(
                is_trusted_evidence(record)
                for record in candidate_records
            )

            candidate_limitations = []

            if independently_trusted:
                candidate_limitations.append(
                    "Identity evidence passed independent trust validation."
                )
            else:
                candidate_limitations.append(
                    "Identity evidence has not passed independent trust validation."
                )

            correlated_record = next(
                (
                    record
                    for record in candidate_records
                    if (
                        record.login_principal_id is not None
                        and record.login_username is not None
                        and record.session_id is not None
                    )
                ),
                None,
            )

            login_account = None
            session = None

            correlated_sessions = {
                (
                    record.host_id,
                    record.boot_id,
                    record.login_principal_id,
                    record.session_id,
                )
                for record in candidate_records
                if record.login_principal_id is not None
                and record.session_id is not None
            }

            if len(correlated_sessions) > 1:
                correlated_record = None
                candidate_limitations.append(
                    "Conflicting login/session evidence prevents "
                    "candidate session correlation."
                )

            if correlated_record is not None:
                login_account = build_identity(
                    correlated_record,
                    is_login=True,
                )

                if login_account is not None:
                    session = {
                        "session_id": correlated_record.session_id,
                        "session_type": correlated_record.session_type,
                        "evidence_ids": sorted({
                            correlated_record.evidence_id,
                            *(
                                [correlated_record.login_evidence_id]
                                if correlated_record.login_evidence_id
                                else []
                            ),
                        }),
                    }

                    candidate_limitations.append(
                        "A matching operating-system login session was observed."
                    )

            if login_account is None:
                candidate_limitations.append(
                    "No matching operating-system login/session correlation was found."
                )

            candidate_limitations.append(
                "Access-right evidence does not independently establish the cause of the filesystem change."
            )

            process_evidence = get_process_evidence(
                candidate_records
            )

            if not process_evidence:
                candidate_limitations.append(
                    "Process information was not available in the operation evidence."
                )

            candidates.append({
                "actor": {
                    **identity,
                    "evidence_ids": evidence_ids,
                },
                "process_evidence": process_evidence,
                "login_account": login_account,
                "session": session,
                "evidence_ids": sorted(
                    set(evidence_ids)
                    | set((login_account or {}).get("evidence_ids", []))
                    | set((session or {}).get("evidence_ids", []))
                ),
                "limitations": candidate_limitations,
            })

        # Aggregate candidate process evidence at the top level.
        top_level_process_evidence = [
            item
            for candidate in candidates
            for item in candidate.get("process_evidence", [])
        ]

        return {
            "attribution_status": "UNKNOWN",
            "actor": None,
            "login_account": None,
            "session": None,
            "candidates": candidates,
            "process_evidence": top_level_process_evidence,
            "evidence_ids": sorted({
                record.evidence_id
                for record in operation_records
                if record.evidence_id
            } | {
                evidence_id
                for candidate in candidates
                for evidence_id in candidate["evidence_ids"]
            }),
            "limitations": [
                "No independently trusted successful file-operation evidence identifying the responsible actor was found.",
            ],
        }

    # Existing trusted successful-operation logic.
    principals = {}

    for record in trusted_operations:
        if record.principal_id is not None:
            principals.setdefault(
                record.principal_id, []
            ).append(record)

    if len(principals) != 1:
        return {
            "attribution_status": (
                "AMBIGUOUS" if principals else "UNKNOWN"
            ),
            "actor": None,
            "login_account": None,
            "session": None,
            "candidates": [],
            "process_evidence": get_process_evidence(
                trusted_operations
            ),
            "evidence_ids": sorted({
                record.evidence_id
                for record in trusted_operations
                if record.evidence_id
            }),
            "limitations": [
                "Actor identity is missing or multiple possible actors exist."
            ],
        }

    principal_records = next(iter(principals.values()))
    operation_record = principal_records[0]

    actor = build_identity(operation_record)

    if actor is None:
        return {
            "attribution_status": "UNKNOWN",
            "actor": None,
            "login_account": None,
            "session": None,
            "candidates": [],
            "process_evidence": get_process_evidence(
                principal_records
            ),
            "evidence_ids": [
                record.evidence_id
                for record in principal_records
                if record.evidence_id
            ],
            "limitations": [
                "Actor identity could not be constructed."
            ],
        }

    auth_records = [
        record for record in records
        if (
            record.login_principal_id is not None
            and record.login_username is not None
            and record.session_id is not None
            and record.host_id == operation_record.host_id
            and operation_record.boot_id is not None
            and record.boot_id == operation_record.boot_id
            and record.timestamp <= operation_record.timestamp
            and is_trusted_evidence(record)
        )
    ]

    correlated_auth = [
        record for record in auth_records
        if (
            record.session_id == operation_record.session_id
            and record.session_id is not None
        )
    ]

    login_account = None
    session = None
    limitations = list(operation_record.coverage_gaps or [])

    if (
        operation_record.boot_id is not None
        and operation_record.login_principal_id is not None
        and operation_record.login_username is not None
        and operation_record.session_id is not None
    ):
        login_account = build_identity(
            operation_record,
            is_login=True,
        )

        session = {
            "session_id": operation_record.session_id,
            "session_type": operation_record.session_type,
            "evidence_ids": sorted({
                operation_record.evidence_id,
                *(
                    [operation_record.login_evidence_id]
                    if operation_record.login_evidence_id
                    else []
                ),
            }),
        }

    elif len(correlated_auth) == 1:
        auth_record = correlated_auth[0]

        login_account = build_identity(
            auth_record,
            is_login=True,
        )

        session = {
            "session_id": auth_record.session_id,
            "session_type": auth_record.session_type,
            "evidence_ids": [auth_record.evidence_id],
        }

    if login_account is not None:
        conflicting = any(
            record.login_principal_id != login_account["principal_id"]
            for record in correlated_auth
        )
        if conflicting:
            login_account = None
            session = None
            limitations.append(
                "Conflicting login identities prevent session verification."
            )

    if login_account is None:
        limitations.append(
            "No independently verified login/session correlation was found."
        )

    evidence_ids = {
        record.evidence_id
        for record in principal_records
        if record.evidence_id
    }

    evidence_ids.update(actor["evidence_ids"])

    if login_account is not None:
        evidence_ids.update(login_account["evidence_ids"])
        evidence_ids.update(
            record.evidence_id
            for record in correlated_auth
            if record.evidence_id
        )

    return {
        "attribution_status": "VERIFIED",
        "actor": actor,
        "login_account": login_account,
        "session": session,
        "candidates": [],
        "process_evidence": get_process_evidence(
            principal_records
        ),
        "evidence_ids": sorted(evidence_ids),
        "limitations": sorted(set(limitations)),
    }
