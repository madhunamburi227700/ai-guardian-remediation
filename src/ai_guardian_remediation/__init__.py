import logging as _logging

from ai_guardian_remediation.config import Settings as _Settings
from ai_guardian_remediation.telemetry.logging import setup_logging as _setup_logging

# Configure JSON logging before any submodule is imported, so that log lines
# emitted at import time (and uvicorn's own loggers) are JSON too.
# Only real level names are accepted (a typo or e.g. LOG_LEVEL=BASIC_FORMAT
# falls back to INFO instead of crashing the import).
_setup_logging(
    log_level=_logging.getLevelNamesMapping().get(_Settings.LOG_LEVEL, _logging.INFO),
    json_format=True,
)
