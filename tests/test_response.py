
import json
import pytest

from pydantic import ValidationError
from app.models.response import (
    UserAttributionResult,
    AttributionStatus,
    ProcessingStatus
)


def create_result():
    return {
        "schema_version": "1.0",
        "attribution_id": "ATTR-001",
        "event_id": "EVENT-001",
        "host_id": "HOST-001",
        "file_path": "/var/log/example.txt",
        "completed_at": "2026-12-16T10:10:00Z",
        "status": "COMPLETED",
        "attribution_status": "UNKNOWN",
        "actor": None,
        "login_account": None,
        "session": None,
        "candidates": [],
        "evidence_ids": [],
        "limitations": ["No reliable operation evidence found"]
    }


def test_unknown_result():
    result = UserAttributionResult.model_validate_json(
        json.dumps(create_result())
    )

    assert result.attribution_status == AttributionStatus.UNKNOWN
    assert result.actor is None


def test_verified_requires_actor():
    data = create_result()
    data["attribution_status"] = "VERIFIED"

    with pytest.raises(ValidationError):
        UserAttributionResult.model_validate_json(json.dumps(data))


def test_ambiguous_requires_null_actor():
    data = create_result()
    data["attribution_status"] = "AMBIGUOUS"
    data["actor"] = "some_user"
    with pytest.raises(ValidationError):
        # your model validation call here
        UserAttributionResult.model_validate_json(json.dumps(data))


def test_invalid_schema_version():
    data = create_result()
    data["schema_version"] = "2.0"

    with pytest.raises(ValidationError):
        UserAttributionResult.model_validate_json(json.dumps(data))


def test_timezone_required():
    data = create_result()
    data["completed_at"] = "2026-12-16T10:10:00"

    with pytest.raises(ValidationError):
        UserAttributionResult.model_validate_json(json.dumps(data))
