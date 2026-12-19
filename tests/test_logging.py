
import json

from app.security.logging_config import JSONFormatter


def test_json_formatter_includes_event_details():
    import logging

    record = logging.LogRecord(
        name="uas",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Test attribution event",
        args=(),
        exc_info=None,
    )

    record.event_id = "EVENT-001"
    record.host_id = "HOST-001"

    formatted = JSONFormatter().format(record)
    data = json.loads(formatted)

    assert data["level"] == "INFO"
    assert data["message"] == "Test attribution event"
    assert data["event_id"] == "EVENT-001"
    assert data["host_id"] == "HOST-001"
