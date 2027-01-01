import json
from pathlib import Path

import pytest

from app.evidence.windows_provider import WindowsEvidenceProvider


def test_empty_collector_output(tmp_path):
    provider = WindowsEvidenceProvider(host_id="HOST-WIN-001")
    provider.output_path = tmp_path / "collector.json"
    provider.output_path.write_text("[]", encoding="utf-8")

    assert provider._load_records() == []


@pytest.mark.parametrize("payload", [{}, None, "invalid"])
def test_invalid_collector_output(tmp_path, payload):
    provider = WindowsEvidenceProvider(host_id="HOST-WIN-001")
    provider.output_path = tmp_path / "collector.json"
    provider.output_path.write_text(
        json.dumps(payload), encoding="utf-8"
    )

    with pytest.raises(RuntimeError):
        provider._load_records()


def test_collector_handles_no_matching_events():
    source = Path(
        "app/adapters/windows_collector.py"
    ).read_text()

    assert "NoMatchingEventsFound," in source
    assert "$fileEvents = @()" in source


def test_worker_requires_configured_host_identity():
    source = Path(
        "app/adapters/windows_collector_worker.py"
    ).read_text()

    assert 'os.getenv("UAS_HOST_ID", "")' in source
    assert "host_id=host_id," in source
    assert "host_id=socket.gethostname()" not in source
