
import pytest
from fastapi import HTTPException

import app.security.auth as auth


def test_authorized_host(monkeypatch):
    monkeypatch.setattr(
        auth,
        "ALLOWED_HOSTS",
        {"HOST-001", "HOST-002"},
    )

    assert auth.verify_host_access("HOST-001") is True


def test_unauthorized_host(monkeypatch):
    monkeypatch.setattr(
        auth,
        "ALLOWED_HOSTS",
        {"HOST-001"},
    )

    with pytest.raises(HTTPException) as error:
        auth.verify_host_access("HOST-999")

    assert error.value.status_code == 403


def test_empty_host_configuration(monkeypatch):
    monkeypatch.setattr(
        auth,
        "ALLOWED_HOSTS",
        set(),
    )

    with pytest.raises(HTTPException) as error:
        auth.verify_host_access("HOST-001")

    assert error.value.status_code == 503
