
import pytest

from datetime import datetime, timedelta, timezone

from app.evidence.fixtures import (
    FixtureEvidenceProvider,
    create_sample_evidence
)
from app.evidence.provider import (
    EvidenceNotFoundError,
    ObjectIdentity
)


@pytest.mark.asyncio
async def test_resolve_evidence():

    provider = FixtureEvidenceProvider(create_sample_evidence())

    result = await provider.resolve("HOST-001", "AUDIT-001")

    assert result.evidence_id == "AUDIT-001"
    assert result.host_id == "HOST-001"


@pytest.mark.asyncio
async def test_evidence_not_found():

    provider = FixtureEvidenceProvider(create_sample_evidence())

    with pytest.raises(EvidenceNotFoundError):
        await provider.resolve("HOST-001", "UNKNOWN-ID")


@pytest.mark.asyncio
async def test_query_evidence():

    provider = FixtureEvidenceProvider(create_sample_evidence())

    now = datetime.now(timezone.utc)

    results = await provider.query(
        host_id="HOST-001",
        time_window=(
            now - timedelta(minutes=5),
            now + timedelta(minutes=5)
        ),
        object_identity=None,
        path="/var/log/example.txt"
    )

    assert len(results) == 1
    assert results[0].event_type == "MODIFIED"


@pytest.mark.asyncio
async def test_other_host_is_not_returned():

    provider = FixtureEvidenceProvider(create_sample_evidence())

    now = datetime.now(timezone.utc)

    results = await provider.query(
        host_id="HOST-999",
        time_window=(
            now - timedelta(minutes=5),
            now + timedelta(minutes=5)
        ),
        object_identity=None,
        path="/var/log/example.txt"
    )

    assert results == []

