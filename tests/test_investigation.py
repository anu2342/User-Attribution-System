import pytest

from app.models.request import (
    UserAttributionRequest,
    OperatingSystem,
    EventType,
)
from app.evidence.fixtures import create_sample_evidence
from app.evidence.provider import (
    EvidenceNotFoundError,
    ObjectIdentity,
)
from app.services.investigation import investigate_event


class FixtureEvidenceProvider:

    def __init__(self, record):
        self.record = record

    async def resolve(self, host_id, evidence_id):
        if (
            self.record.host_id == host_id
            and self.record.evidence_id == evidence_id
        ):
            return self.record

        raise EvidenceNotFoundError(evidence_id)

    async def query(
        self,
        host_id,
        time_window,
        object_identity,
        path,
    ):
        if self.record.host_id != host_id:
            return []

        if not (
            time_window[0]
            <= self.record.timestamp
            <= time_window[1]
        ):
            return []

        if self.record.file_path != path:
            return []

        return [self.record]


@pytest.mark.asyncio
async def test_investigation_with_matching_synthetic_evidence():

    evidence = create_sample_evidence()[0]

    request = UserAttributionRequest(
        schema_version="1.0",
        event_id="EVENT-001",
        host_id="HOST-001",
        os=OperatingSystem.LINUX,
        detected_at=evidence.timestamp,
        event_type=EventType.MODIFIED,
        file_path="/var/log/example.txt",
        previous_path=None,
        file_identity=None,
        change_window=None,
        evidence_refs=[],
        process_attribution_id=None,
    )

    provider = FixtureEvidenceProvider(evidence)

    result = await investigate_event(request, provider)

    assert result["event_id"] == "EVENT-001"
    assert result["host_id"] == "HOST-001"
    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None

    assert any(
        "failed validation" in limitation
        for limitation in result["limitations"]
    )

    assert any(
        "Synthetic evidence is not trusted" in limitation
        for limitation in result["limitations"]
    )


@pytest.mark.asyncio
async def test_investigation_with_no_matching_evidence():

    evidence = create_sample_evidence()[0]

    request = UserAttributionRequest(
        schema_version="1.0",
        event_id="EVENT-002",
        host_id="HOST-001",
        os=OperatingSystem.LINUX,
        detected_at=evidence.timestamp,
        event_type=EventType.DELETED,
        file_path="/var/log/example.txt",
        previous_path=None,
        file_identity=None,
        change_window=None,
        evidence_refs=[],
        process_attribution_id=None,
    )

    provider = FixtureEvidenceProvider(evidence)

    result = await investigate_event(request, provider)

    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


@pytest.mark.asyncio
async def test_investigation_matches_linux_rename_destination_and_source():

    evidence = create_sample_evidence()[0]
    evidence.event_type = "RENAMED"
    evidence.file_path = "/tmp/renamed_destination.txt"
    evidence.previous_path = "/tmp/renamed_source.txt"

    class RenameEvidenceProvider(FixtureEvidenceProvider):

        def __init__(self, record):
            super().__init__(record)
            self.queried_paths = []

        async def query(
            self,
            host_id,
            time_window,
            object_identity,
            path,
        ):
            self.queried_paths.append(path)

            return await super().query(
                host_id,
                time_window,
                object_identity,
                path,
            )

    request = UserAttributionRequest(
        schema_version="1.0",
        event_id="EVENT-RENAME-001",
        host_id="HOST-001",
        os=OperatingSystem.LINUX,
        detected_at=evidence.timestamp,
        event_type=EventType.RENAMED,
        file_path="/tmp/renamed_destination.txt",
        previous_path="/tmp/renamed_source.txt",
        file_identity=None,
        change_window=None,
        evidence_refs=[],
        process_attribution_id=None,
    )

    provider = RenameEvidenceProvider(evidence)

    result = await investigate_event(request, provider)

    assert provider.queried_paths == [
        "/tmp/renamed_destination.txt",
        "/tmp/renamed_source.txt",
    ]
    assert evidence.evidence_id in result["evidence_ids"]
    assert result["event_type"] == "RENAMED"


@pytest.mark.asyncio
async def test_rename_investigation_rejects_wrong_source_path_with_same_identity():

    evidence = create_sample_evidence()[0]
    evidence.event_type = "RENAMED"
    evidence.file_path = "/tmp/renamed_destination.txt"
    evidence.previous_path = "/tmp/renamed_source.txt"
    evidence.object_identity = ObjectIdentity(
        volume_id="08:02",
        object_id="2883653",
    )

    request = UserAttributionRequest(
        schema_version="1.0",
        event_id="EVENT-RENAME-WRONG-SOURCE",
        host_id="HOST-001",
        os=OperatingSystem.LINUX,
        detected_at=evidence.timestamp,
        event_type=EventType.RENAMED,
        file_path="/tmp/renamed_destination.txt",
        previous_path="/tmp/different_source.txt",
        file_identity={
            "volume_id": "08:02",
            "object_id": "2883653",
        },
        change_window=None,
        evidence_refs=[],
        process_attribution_id=None,
    )

    provider = FixtureEvidenceProvider(evidence)

    result = await investigate_event(request, provider)

    assert result["evidence_count"] == 0
    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("use_identity", [False, True])
async def test_write_access_rejects_unrelated_evidence(use_identity):
    evidence = create_sample_evidence()[0]
    evidence.event_type = "WRITE_ACCESS"
    evidence.file_path = "/tmp/unrelated.txt"
    evidence.object_identity = ObjectIdentity(
        volume_id="08:02",
        object_id="999",
    )

    class UnscopedProvider(FixtureEvidenceProvider):
        async def query(self, *args, **kwargs):
            return [self.record]

    request = UserAttributionRequest(
        schema_version="1.0",
        event_id="EVENT-WRITE-SCOPE",
        host_id=evidence.host_id,
        os=OperatingSystem.LINUX,
        detected_at=evidence.timestamp,
        event_type=EventType.MODIFIED,
        file_path="/tmp/target.txt",
        previous_path=None,
        file_identity={
            "volume_id": "08:02",
            "object_id": "100",
        } if use_identity else None,
        change_window=None,
        evidence_refs=[],
        process_attribution_id=None,
    )

    result = await investigate_event(
        request, UnscopedProvider(evidence)
    )

    assert result["evidence_count"] == 0
    assert evidence.evidence_id not in result["evidence_ids"]
    assert result["attribution_status"] == "UNKNOWN"
    assert result["actor"] is None
