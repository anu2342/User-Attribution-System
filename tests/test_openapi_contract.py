import json
from pathlib import Path
from app.main import app


def test_exported_schema_matches_runtime():
    path = Path(__file__).resolve().parents[1] / "openapi.json"
    assert json.loads(path.read_text()) == app.openapi()


def test_queue_overload_documentation():
    post = app.openapi()["paths"]["/v1/user-attributions"]["post"]
    response = post["responses"]["503"]
    assert response["headers"]["Retry-After"]["schema"]["example"] == 5


def test_readiness_documentation():
    ready = app.openapi()["paths"]["/health/ready"]["get"]
    assert "503" in ready["responses"]


def test_public_endpoint_security():
    paths = app.openapi()["paths"]
    for path in ("/", "/health/live", "/health/ready"):
        assert paths[path]["get"]["security"] == []


def test_protected_endpoint_security():
    paths = app.openapi()["paths"]
    assert paths["/v1/user-attributions"]["post"]["security"] == [
        {"APIKeyHeader": []}
    ]
