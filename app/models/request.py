
from datetime import datetime, timezone
from enum import Enum
from pathlib import PurePosixPath, PureWindowsPath
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class OperatingSystem(str, Enum):
    LINUX = "LINUX"
    WINDOWS = "WINDOWS"


class EventType(str, Enum):
    CREATED = "CREATED"
    MODIFIED = "MODIFIED"
    DELETED = "DELETED"
    RENAMED = "RENAMED"
    METADATA_CHANGED = "METADATA_CHANGED"


class EvidenceKind(str, Enum):
    OS_AUDIT = "OS_AUDIT"
    PROCESS_LOG = "PROCESS_LOG"
    AUTH_LOG = "AUTH_LOG"


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=False,
    )

class EvidenceReference(StrictModel):
    evidence_id: str = Field(min_length=1)
    kind: EvidenceKind


class FileIdentity(StrictModel):
    volume_id: Optional[str] = None
    object_id: Optional[str] = None

    @model_validator(mode="after")
    def check_identity(self):
        if not self.volume_id and not self.object_id:
            raise ValueError("At least one file identity value is required")
        return self


class ChangeWindow(StrictModel):
    start_at: datetime
    end_at: datetime

    @field_validator("start_at", "end_at")
    @classmethod
    def validate_utc(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must include a timezone")
        if value.utcoffset().total_seconds() != 0:
            raise ValueError("Timestamp must be in UTC")
        return value

    @model_validator(mode="after")
    def validate_window(self):
        if self.start_at > self.end_at:
            raise ValueError("start_at cannot be after end_at")
        if (self.end_at - self.start_at).total_seconds() > 3600:
            raise ValueError("Investigation window cannot exceed one hour")
        return self


class UserAttributionRequest(StrictModel):
    schema_version: str
    event_id: str = Field(min_length=1)
    host_id: str = Field(min_length=1)
    os: OperatingSystem
    detected_at: datetime
    event_type: EventType
    file_path: str = Field(min_length=1)
    previous_path: Optional[str]
    file_identity: Optional[FileIdentity]
    change_window: Optional[ChangeWindow]
    evidence_refs: list[EvidenceReference] = Field(max_length=100)
    process_attribution_id: Optional[str]

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value):
        if value != "1.0":
            raise ValueError("Only schema version 1.0 is supported")
        return value

    @field_validator("detected_at")
    @classmethod
    def validate_detected_at(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("detected_at must include a timezone")
        if value.utcoffset().total_seconds() != 0:
            raise ValueError("detected_at must be in UTC")
        return value

    @model_validator(mode="after")
    def validate_paths(self):
        if self.os == OperatingSystem.LINUX:
            current = PurePosixPath(self.file_path)
            if not current.is_absolute():
                raise ValueError("Linux file_path must be absolute")

            if self.previous_path is not None:
                previous = PurePosixPath(self.previous_path)
                if not previous.is_absolute():
                    raise ValueError("Linux previous_path must be absolute")

        elif self.os == OperatingSystem.WINDOWS:
            current = PureWindowsPath(self.file_path)
            if not current.is_absolute():
                raise ValueError("Windows file_path must be absolute")

            if self.previous_path is not None:
                previous = PureWindowsPath(self.previous_path)
                if not previous.is_absolute():
                    raise ValueError("Windows previous_path must be absolute")

        if self.event_type == EventType.RENAMED:
            if not self.previous_path:
                raise ValueError("previous_path is required for RENAMED events")
            if self.previous_path == self.file_path:
                raise ValueError("previous_path and file_path must be different")
        elif self.previous_path is not None:
            raise ValueError("previous_path must be null unless event is RENAMED")

        return self
