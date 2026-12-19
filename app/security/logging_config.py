
import logging
import json
from datetime import datetime, timezone
from pathlib import Path


LOG_DIRECTORY = Path("logs")
LOG_DIRECTORY.mkdir(exist_ok=True)

LOG_FILE = LOG_DIRECTORY / "uas.log"


class JSONFormatter(logging.Formatter):
    def format(self, record):
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        if hasattr(record, "event_id"):
            log_entry["event_id"] = record.event_id

        if hasattr(record, "attribution_id"):
            log_entry["attribution_id"] = record.attribution_id

        if hasattr(record, "host_id"):
            log_entry["host_id"] = record.host_id

        if record.exc_info:
            log_entry["exception"] = self.formatException(
                record.exc_info
            )

        return json.dumps(log_entry)


def configure_logging():
    logger = logging.getLogger("uas")
    logger.setLevel(logging.INFO)

    if logger.handlers:
        return logger

    formatter = JSONFormatter()

    file_handler = logging.FileHandler(
        LOG_FILE,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


logger = configure_logging()
