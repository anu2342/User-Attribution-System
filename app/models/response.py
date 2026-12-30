from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import (
    BaseModel,
    ConfigDict,
    field_validator,
    model_validator,
)


class StrictResponseModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ProcessingStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class AttributionStatus(str, Enum):
    VERIFIED = "VERIFIED"
    AMBIGUOUS = "AMBIGUOUS"
    UNKNOWN = "UNKNOWN"


class AccountType(str, Enum):
    HUMAN_ACCOUNT = "HUMAN_ACCOUNT"
    SERVICE = "SERVICE"
    SYSTEM = "SYSTEM"
    UNKNOWN = "UNKNOWN"


class IdentityRecord(StrictResponseModel):
    principal_id: str
    username: Optional[str]
    domain: Optional[str]
    account_type: AccountType
    evidence_ids: list[str]


class SessionRecord(StrictResponseModel):
    session_id: Optional[str]
    session_type: Optional[str]
    evidence_ids: list[str]


class ProcessEvidenceRecord(StrictResponseModel):
    process_id: Optional[str]
    process_name: Optional[str]
    evidence_id: str
    integrity_verified: bool = False
    digest_verified: bool = False
    manifest_verified: bool = False
    collector_registered: bool = False
    signature_verified: bool = False
    independent_source_trusted: bool = False


class AttributionCandidate(StrictResponseModel):
    actor: IdentityRecord
    process_evidence: list[ProcessEvidenceRecord] = []
    login_account: Optional[IdentityRecord]
    session: Optional[SessionRecord]
    evidence_ids: list[str]
    limitations: list[str]


class UserAttributionResult(StrictResponseModel):
    schema_version: str
    attribution_id: str
    event_id: str
    host_id: str
    file_path: str
    completed_at: datetime
    status: ProcessingStatus
    attribution_status: AttributionStatus
    actor: Optional[IdentityRecord]
    login_account: Optional[IdentityRecord]
    session: Optional[SessionRecord]
    candidates: list[AttributionCandidate]
    process_evidence: list[ProcessEvidenceRecord] = []
    evidence_ids: list[str]
    limitations: list[str]
    independent_source_trusted: bool = False

    @field_validator("completed_at")
    @classmethod
    def validate_completed_at(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("completed_at must include a timezone")

        if value.utcoffset().total_seconds() != 0:
            raise ValueError("completed_at must be UTC")

        return value

    @model_validator(mode="after")
    def validate_attribution(self):
        if self.schema_version != "1.0":
            raise ValueError("Only schema version 1.0 is supported")

        if self.attribution_status in (
            AttributionStatus.UNKNOWN,
            AttributionStatus.AMBIGUOUS,
        ):
            if self.actor is not None:
                raise ValueError(
                    "Actor must be null for UNKNOWN or AMBIGUOUS results"
                )

        if self.status not in (
            ProcessingStatus.COMPLETED,
            ProcessingStatus.PARTIAL,
        ):
            raise ValueError(
                "A final attribution result must have COMPLETED or PARTIAL status"
            )

        if self.attribution_status == AttributionStatus.VERIFIED:
            if self.actor is None:
                raise ValueError("VERIFIED result requires an actor")

        return self


class AttributionJobResponse(StrictResponseModel):
    schema_version: str
    attribution_id: str
    event_id: str
    status: ProcessingStatus
    result: Optional[UserAttributionResult]

    @model_validator(mode="after")
    def validate_job(self):
        if self.schema_version != "1.0":
            raise ValueError("Only schema version 1.0 is supported")

        if self.status in (
            ProcessingStatus.QUEUED,
            ProcessingStatus.RUNNING,
        ):
            if self.result is not None:
                raise ValueError("Active jobs must not contain a result")

        if self.status in (
            ProcessingStatus.COMPLETED,
            ProcessingStatus.PARTIAL,
        ):
            if self.result is None:
                raise ValueError("Completed jobs must contain a result")

        if self.status == ProcessingStatus.FAILED:
            if self.result is not None:
                raise ValueError("Failed jobs must not contain a result")

        return self
