
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.models.response import (
    AttributionJobResponse,
    ProcessingStatus,
)


def create_response_data():
    return {
        "schema_version": "1.0",
        "attribution_id": "JOB-001",
        "event_id": "EVENT-001",
        "status": ProcessingStatus.QUEUED,
        "result": None,
    }


def test_valid_queued_job_response():
    response = AttributionJobResponse(**create_response_data())

    assert response.attribution_id == "JOB-001"
    assert response.event_id == "EVENT-001"
    assert response.status == ProcessingStatus.QUEUED
    assert response.result is None


def test_invalid_job_status():
    data = create_response_data()
    data["status"] = "INVALID"

    with pytest.raises(ValidationError):
        AttributionJobResponse(**data)


def test_missing_required_field():
    data = create_response_data()
    del data["event_id"]

    with pytest.raises(ValidationError):
        AttributionJobResponse(**data)
