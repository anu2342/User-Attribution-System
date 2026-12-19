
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
        "evidence_ids": [record.evidence_id],
    }


def is_trusted_evidence(record):
    provenance = getattr(record, "provenance", None)

    return (
        getattr(record, "integrity_verified", False) is True
        and record.source != "SYNTHETIC_TEST_FIXTURE"
        and bool(provenance)
        and bool(provenance.strip())
        and not provenance.strip().lower().startswith("synthetic")
    )


def determine_attribution(
    records: list[NormalizedEvidenceRecord],
    expected_event_type: str,
) -> dict:

    # A Windows 4663 WRITE_ACCESS event is useful identity evidence
    # for a MODIFIED request, but does not prove file modification.
    operation_records = [
        record for record in records
        if (
            record.operation_successful
            and (
                record.event_type == expected_event_type
                or (
                    expected_event_type == "MODIFIED"
                    and record.event_type == "WRITE_ACCESS"
                )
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
            "evidence_ids": sorted({
                record.evidence_id
                for record in records
                if record.evidence_id
            }),
            "limitations": [
                "No matching successful file operation evidence found."
            ],
        }

    trusted_operations = [
        record for record in operation_records
        if is_trusted_evidence(record)
    ]

    if not trusted_operations:
        candidates = []
        candidate_records = {}

        for record in operation_records:
            identity = build_identity(record)

            if identity is None:
                continue

            candidate_records.setdefault(
                identity["principal_id"], []
            ).append((record, identity))

        for principal_records in candidate_records.values():
            first_record, identity = principal_records[0]

            evidence_ids = sorted({
                record.evidence_id
                for record, _ in principal_records
            })

            login_account = None
            session = None

            # Preserve the observed Logon ID, but do not represent
            # it as an independently verified login session.
            if first_record.session_id is not None:
                session = {
                    "session_id": first_record.session_id,
                    "session_type": first_record.session_type,
                    "evidence_ids": [first_record.evidence_id],
                }

            candidates.append({
                "actor": {
                    **identity,
                    "evidence_ids": evidence_ids,
                },
                "login_account": login_account,
                "session": session,
                "evidence_ids": evidence_ids,
                "limitations": [
                    "Identity is observed in unvalidated operating-system evidence.",
                    "Write access does not independently confirm file modification.",
                ],
            })

        return {
            "attribution_status": "UNKNOWN",
            "actor": None,
            "login_account": None,
            "session": None,
            "candidates": candidates,
            "evidence_ids": sorted({
                record.evidence_id for record in operation_records
            }),
            "limitations": [
                "Operation evidence has not passed independent trust validation.",
                "Actual file modification is not independently confirmed.",
            ],
        }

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
            "evidence_ids": sorted({
                record.evidence_id for record in trusted_operations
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
            "evidence_ids": [
                record.evidence_id for record in principal_records
            ],
            "limitations": [
                "Actor identity could not be constructed."
            ],
        }

    auth_records = [
        record for record in records
        if (
            record.event_type is None
            and record.login_principal_id is not None
            and record.login_username is not None
            and record.session_id is not None
            and is_trusted_evidence(record)
        )
    ]

    correlated_auth = [
        record for record in auth_records
        if (
            getattr(record, "correlation_id", None) is not None
            and getattr(operation_record, "correlation_id", None) is not None
            and record.correlation_id == operation_record.correlation_id
        )
    ]

    login_account = None
    session = None
    limitations = list(operation_record.coverage_gaps or [])

    if (
        operation_record.login_principal_id is not None
        and operation_record.login_username is not None
        and operation_record.session_id is not None
    ):
        login_account = build_identity(
            operation_record, is_login=True
        )

        session = {
            "session_id": operation_record.session_id,
            "session_type": operation_record.session_type,
            "evidence_ids": [operation_record.evidence_id],
        }

    elif len(correlated_auth) == 1:
        auth_record = correlated_auth[0]

        login_account = build_identity(
            auth_record, is_login=True
        )

        session = {
            "session_id": auth_record.session_id,
            "session_type": auth_record.session_type,
            "evidence_ids": [auth_record.evidence_id],
        }

    if login_account is None:
        limitations.append(
            "No independently verified login/session correlation was found."
        )

    evidence_ids = {
        record.evidence_id for record in principal_records
    }

    if login_account is not None and len(correlated_auth) == 1:
        evidence_ids.update(
            record.evidence_id for record in correlated_auth
        )

    return {
        "attribution_status": "VERIFIED",
        "actor": actor,
        "login_account": login_account,
        "session": session,
        "candidates": [],
        "evidence_ids": sorted(evidence_ids),
        "limitations": sorted(set(limitations)),
    }
