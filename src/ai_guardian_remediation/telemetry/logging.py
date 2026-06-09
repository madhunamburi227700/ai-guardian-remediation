"""
Structured JSON logging for telemetry.

Simplified: StructuredLogger removed.
Use standard logging.getLogger(__name__) everywhere.
Structured fields are passed via the stdlib extra={} kwarg:

    logger.error("api_error", extra={"method": "GET", "status": 500})
"""

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any, Dict


# Standard LogRecord attributes — excluded from the JSON body to avoid noise
_LOG_RECORD_BUILTINS = frozenset([
    "name", "msg", "args", "created", "filename", "funcName",
    "levelname", "levelno", "lineno", "module", "msecs",
    "message", "pathname", "process", "processName", "relativeCreated",
    "thread", "threadName", "exc_info", "exc_text", "stack_info", "extra",
    "taskName",  # Python 3.12+
])


class JSONFormatter(logging.Formatter):
    """Emits one JSON object per log line — compatible with Loki label extraction."""

    def format(self, record: logging.LogRecord) -> str:
        entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level":     record.levelname,
            "logger":    record.name,
            "message":   record.getMessage(),
        }

        # Merge any non-standard attributes injected via extra={}
        for key, value in record.__dict__.items():
            if key not in _LOG_RECORD_BUILTINS and not key.startswith("_"):
                entry[key] = value

        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)

        return json.dumps(entry, default=str)


def setup_logging(log_level: int = logging.INFO, json_format: bool = True) -> None:
    """
    Configure the root logger once at startup.
    Call this before any other module creates a logger.
    """
    root = logging.getLogger()
    root.setLevel(log_level)

    # Remove any handlers added by imported libs before we got here
    for handler in root.handlers[:]:
        root.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(log_level)
    handler.setFormatter(
        JSONFormatter()
        if json_format
        else logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    )
    root.addHandler(handler)

    # Suppress chatty third-party loggers
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)
    logging.getLogger("grpc").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a standard Logger. Use logger.info/error/warning(msg, extra={...})."""
    return logging.getLogger(name)