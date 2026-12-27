
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Protocol


@dataclass
class ObjectIdentity:
    volume_id: Optional[str] = None
    object_id: Optional[str] = None


@dataclass
class NormalizedEvidenceRecord:
    evidence_id: str
    source: str
    native_record_id: str
    timestamp: datetime
    host_id: str
    boot_id: Optional[str]
    digest: Optional[str]
    provenance: str

    collector_id: Optional[str] = None
    collection_key_id: Optional[str] = None
    integrity_verified: bool = False
    independent_source_trusted: bool = False

    # Independent collector attestation
    collector_manifest: Optional[dict] = None
    collector_signature: Optional[str] = None
    collector_algorithm: Optional[str] = None

    raw_event_xml: Optional[str] = None
    raw_event_data: Optional[str] = None

    provider_name: Optional[str] = None
    channel: Optional[str] = None
    computer_name: Optional[str] = None
    event_version: Optional[str] = None

    # Process information captured from Windows Security Event 4663
    process_id: Optional[str] = None
    process_name: Optional[str] = None
    file_path: Optional[str] = None
    object_identity: Optional[ObjectIdentity] = None
    event_type: Optional[str] = None
    operation_successful: bool = False

    principal_id: Optional[str] = None
    username: Optional[str] = None
    domain: Optional[str] = None
    account_type: str = "UNKNOWN"

    login_principal_id: Optional[str] = None
    login_username: Optional[str] = None
    session_id: Optional[str] = None
    session_type: Optional[str] = None

    correlation_id: Optional[str] = None
    coverage_gaps: list[str] = field(default_factory=list)


class EvidenceNotFoundError(Exception):
    pass


class EvidenceProvider(Protocol):

    async def resolve(
        self,
        host_id: str,
        evidence_id: str,
    ) -> NormalizedEvidenceRecord:
        ...

    async def query(
        self,
        host_id: str,
        time_window: tuple[datetime, datetime],
        object_identity: Optional[ObjectIdentity],
        path: Optional[str],
    ) -> list[NormalizedEvidenceRecord]:
        ...

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Protocol


@dataclass
class ObjectIdentity:
    volume_id: Optional[str] = None
    object_id: Optional[str] = None


@dataclass
class NormalizedEvidenceRecord:
    evidence_id: str
    source: str
    native_record_id: str
    timestamp: datetime
    host_id: str
    boot_id: Optional[str]
    digest: Optional[str]
    provenance: str

    collector_id: Optional[str] = None
    collection_key_id: Optional[str] = None
    integrity_verified: bool = False

    # Independent collector attestation
    collector_manifest: Optional[dict] = None
    collector_signature: Optional[str] = None
    collector_algorithm: Optional[str] = None

    raw_event_xml: Optional[str] = None
    raw_event_data: Optional[str] = None

    provider_name: Optional[str] = None
    channel: Optional[str] = None
    computer_name: Optional[str] = None
    event_version: Optional[str] = None

    # Process information captured from Windows Security Event 4663
    process_id: Optional[str] = None
    process_name: Optional[str] = None
    file_path: Optional[str] = None
    object_identity: Optional[ObjectIdentity] = None
    event_type: Optional[str] = None
    operation_successful: bool = False

    principal_id: Optional[str] = None
    username: Optional[str] = None
    domain: Optional[str] = None
    account_type: str = "UNKNOWN"

    login_principal_id: Optional[str] = None
    login_username: Optional[str] = None
    session_id: Optional[str] = None
    session_type: Optional[str] = None

    correlation_id: Optional[str] = None
    coverage_gaps: list[str] = field(default_factory=list)


class EvidenceNotFoundError(Exception):
    pass


class EvidenceProvider(Protocol):

    async def resolve(
        self,
        host_id: str,
        evidence_id: str,
    ) -> NormalizedEvidenceRecord:
        ...

    async def query(
        self,
        host_id: str,
        time_window: tuple[datetime, datetime],
        object_identity: Optional[ObjectIdentity],
        path: Optional[str],
    ) -> list[NormalizedEvidenceRecord]:
        ...
