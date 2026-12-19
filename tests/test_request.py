
import json
import pytest

from pydantic import ValidationError
from app.models.request import UserAttributionRequest


VALID_REQUEST = {
    "schema_version": "1.0",
    "event_id": "EVENT-001",
    "host_id": "HOST-001",
    "os": "LINUX",
    "detected_at": "2026-12-16T10:00:00Z",
    "event_type": "MODIFIED",
    "file_path": "/var/log/example.txt",
    "previous_path": None,
    "file_identity": None,
    "change_window": None,
    "evidence_refs": [
        {
            "evidence_id": "AUDIT-001",
            "kind": "OS_AUDIT"
        }
    ],
    "process_attribution_id": None
}


def test_valid_request():
    request = UserAttributionRequest.model_validate_json(
        json.dumps(VALID_REQUEST)
    )

    assert request.event_id == "EVENT-001"
    assert request.os.value == "LINUX"


def test_invalid_schema_version():
    data = VALID_REQUEST.copy()
    data["schema_version"] = "2.0"

    with pytest.raises(ValidationError):
        UserAttributionRequest.model_validate_json(json.dumps(data))


def test_missing_event_id():
    data = VALID_REQUEST.copy()
    del data["event_id"]

    with pytest.raises(ValidationError):
        UserAttributionRequest.model_validate_json(json.dumps(data))


def test_invalid_linux_path():
    data = VALID_REQUEST.copy()
    data["file_path"] = "C:\\example.txt"

    with pytest.raises(ValidationError):
        UserAttributionRequest.model_validate_json(json.dumps(data))


def test_rename_without_previous_path():
    data = VALID_REQUEST.copy()
    data["event_type"] = "RENAMED"

    with pytest.raises(ValidationError):
        UserAttributionRequest.model_validate_json(json.dumps(data))


def test_unknown_field_rejected():
    data = VALID_REQUEST.copy()
    data["extra_field"] = "not_allowed"

    with pytest.raises(ValidationError):
        UserAttributionRequest.model_validate_json(json.dumps(data))
