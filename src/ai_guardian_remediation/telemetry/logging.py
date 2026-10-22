"""
Structured JSON logging, shaped for Elasticsearch (Elastic Common Schema).

Every line written to stdout is one JSON object. Three things happen to every
record on its way out, all on the single root handler so no call site has to
remember anything:

  1. ``RunIdFilter``   copies the current run ID and track ID (ContextVars) onto the record.
  2. ``ScrubFilter``   redacts secrets from the message, extras and tracebacks.
  3. ``JSONFormatter`` maps fields onto a fixed, typed schema (see ``FIELD_SCHEMA``).

Use the standard library everywhere:

    logger = logging.getLogger(__name__)
    logger.info("pr_created", extra={"duration_ms": 2300, "status": 201})

Why a fixed schema: Elasticsearch fixes a field's type the first time it sees
it. If one line has ``"status": 500`` and a later one ``"status": "failed"`` the
second is rejected and the loss is silent. So every well-known ``extra`` key is
mapped to an ECS field and coerced to that field's type; a value that cannot be
coerced, and any key we have not agreed on, is stringified into ``labels.<key>``
(ECS's free-form, all-keyword bucket) where it cannot conflict with anything.
"""

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Tuple

from ai_guardian_remediation.telemetry.run_context import request_id_var, run_id_var, track_id_var
from ai_guardian_remediation.telemetry.scrub import is_secret_key, scrub_secrets

SERVICE_NAME = "ai-guardian-remediation"
REDACTED = "***REDACTED***"


# ── Field schema ──────────────────────────────────────────────────────────────

def _to_keyword(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, default=str)
    return str(value)


def _to_long(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("bool is not a long")
    if isinstance(value, (int, float)):
        return int(value)
    return int(str(value).strip())


def _to_float(value: Any) -> float:
    if isinstance(value, bool):
        raise ValueError("bool is not a float")
    return float(value)


def _ms_to_ns(value: Any) -> int:
    # ECS event.duration is in nanoseconds
    return int(_to_float(value) * 1_000_000)


# extra key -> (ECS field path, coercion function). Keep this list SMALL and
# agreed with whoever owns the Elasticsearch index template.
FIELD_SCHEMA: Dict[str, Tuple[str, Callable[[Any], Any]]] = {
    # HTTP request/response (metrics middleware "api_error" lines, SCM/CSPM calls)
    "method":      ("http.request.method", _to_keyword),
    "status":      ("http.response.status_code", _to_long),
    "request_id":  ("http.request.id", _to_keyword),
    "resp_body":   ("http.response.body.content", _to_keyword),
    "path":        ("url.path", _to_keyword),
    "query":       ("url.query", _to_keyword),
    "user_agent":  ("user_agent.original", _to_keyword),
    "remote_addr": ("source.address", _to_keyword),
    # Timing: every external call / milestone reports how long it took
    "duration_ms": ("event.duration", _ms_to_ns),
    "latency_ms":  ("event.duration", _ms_to_ns),
    # What happened / to what (low-cardinality, so they are cheap to filter on)
    "event":       ("event.action", _to_keyword),
    "outcome":     ("event.outcome", _to_keyword),    # success | failure | unknown
    "provider":    ("labels.provider", _to_keyword),  # github | azure | bitbucket | claude | db | cspm_mcp
    # Agent results — typed so they can be summed / averaged in Kibana
    "total_tokens": ("ai_guardian.total_tokens", _to_long),
    "num_turns":    ("ai_guardian.num_turns", _to_long),
    "cost_usd":     ("ai_guardian.cost_usd", _to_float),
}


def _has_path(doc: Dict[str, Any], path: str) -> bool:
    node: Any = doc
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return True


def _set_path(doc: Dict[str, Any], path: str, value: Any) -> None:
    node = doc
    parts = path.split(".")
    for part in parts[:-1]:
        child = node.get(part)
        if not isinstance(child, dict):
            child = node[part] = {}
        node = child
    node[parts[-1]] = value


# Standard LogRecord attributes — never treated as user-supplied extras
_LOG_RECORD_BUILTINS = frozenset([
    "name", "msg", "args", "created", "filename", "funcName",
    "levelname", "levelno", "lineno", "module", "msecs",
    "message", "pathname", "process", "processName", "relativeCreated",
    "thread", "threadName", "exc_info", "exc_text", "stack_info", "extra",
    "taskName",       # Python 3.12+
    "run_id",         # added by RunIdFilter, emitted explicitly below
    "track_id",       # added by RunIdFilter, emitted explicitly below
    "color_message",  # uvicorn adds an ANSI-coloured duplicate of the message
])


# DEBUG lines carry agent prompts and messages (customer code, tool output).
# Bound their size so one line cannot flood the log pipeline.
DEBUG_MAX_CHARS = 4000


def _truncate_debug(record: logging.LogRecord, message: str) -> str:
    if record.levelno <= logging.DEBUG and len(message) > DEBUG_MAX_CHARS:
        return f"{message[:DEBUG_MAX_CHARS]}...[truncated {len(message) - DEBUG_MAX_CHARS} chars]"
    return message


# ── Filters ───────────────────────────────────────────────────────────────────

class RunIdFilter(logging.Filter):
    """Copy the current run ID and track ID (ContextVars) onto every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.run_id = run_id_var.get()
        record.track_id = track_id_var.get()
        request_id = request_id_var.get()
        if request_id and not hasattr(record, "request_id"):
            record.request_id = request_id  # -> http.request.id via FIELD_SCHEMA
        return True


class ScrubFilter(logging.Filter):
    """Redact secrets from everything that can reach the output.

    Runs on the root *handler* (not a logger) so it sees records from every
    logger in the process, including third-party and uvicorn ones.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            try:
                message = record.getMessage()
            except Exception:  # bad %-args must not lose the line
                message = str(record.msg)
            # scrub first, then truncate: a token cut by the limit would no longer match
            record.msg = _truncate_debug(record, scrub_secrets(message))
            record.args = ()

            for key, value in list(record.__dict__.items()):
                if key in _LOG_RECORD_BUILTINS or key.startswith("_") or value is None:
                    continue
                if is_secret_key(key):
                    setattr(record, key, REDACTED)
                elif isinstance(value, str):
                    setattr(record, key, scrub_secrets(value))
                elif not isinstance(value, (int, float, bool)):
                    # dict/list, but also exceptions, bytes, Paths, models...
                    # anything the formatter will later turn into text
                    setattr(record, key, scrub_secrets(_to_keyword(value)))

            if record.exc_info and not record.exc_text:
                record.exc_text = scrub_secrets(
                    logging.Formatter().formatException(record.exc_info)
                )
            if record.stack_info:
                record.stack_info = scrub_secrets(record.stack_info)
        except Exception:
            # Scrubbing is a safety net; if it ever breaks, drop the content
            # rather than risk leaking it.
            record.msg, record.args = "<log record dropped: scrubber failure>", ()
            record.exc_info = record.exc_text = record.stack_info = None
        return True


# ── Formatter ─────────────────────────────────────────────────────────────────

class JSONFormatter(logging.Formatter):
    """One ECS-shaped JSON object per line. Never raises."""

    def format(self, record: logging.LogRecord) -> str:
        try:
            return json.dumps(self._build(record), default=str)
        except Exception as exc:  # last resort: still emit valid JSON
            return json.dumps({
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "log": {"level": "error", "logger": __name__},
                "message": "log formatting failed",
                "error": {"type": type(exc).__name__},
                "service": {"name": SERVICE_NAME},
            })

    def _build(self, record: logging.LogRecord) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "@timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "log": {"level": record.levelname.lower(), "logger": record.name},
            "message": record.getMessage(),
            "service": {"name": SERVICE_NAME},
        }

        run_id = getattr(record, "run_id", None)
        if run_id:
            entry["run_id"] = run_id
        track_id = getattr(record, "track_id", None)
        if track_id:
            entry["track_id"] = track_id

        for key, value in record.__dict__.items():
            if key in _LOG_RECORD_BUILTINS or key.startswith("_") or value is None:
                continue
            mapped = FIELD_SCHEMA.get(key)
            if mapped:
                path, coerce = mapped
                try:
                    if not _has_path(entry, path):  # first writer wins, the rest go to labels
                        _set_path(entry, path, coerce(value))
                        continue
                except (ValueError, TypeError, OverflowError):
                    pass  # wrong type for the agreed field -> fall through to labels
            _set_path(entry, f"labels.{key}", _to_keyword(value))

        if record.exc_info:
            exc_type, exc_value, _ = record.exc_info
            entry["error"] = {
                "type": exc_type.__name__ if exc_type else "Exception",
                "message": scrub_secrets(str(exc_value)),
                "stack_trace": record.exc_text
                or scrub_secrets(self.formatException(record.exc_info)),
            }

        if record.stack_info:
            _set_path(entry, "labels.stack_info", record.stack_info)

        return entry


# ── Setup ─────────────────────────────────────────────────────────────────────

_THIRD_PARTY_LEVELS = {
    "urllib3": logging.WARNING,
    "requests": logging.WARNING,
    "grpc": logging.WARNING,
    "httpx": logging.WARNING,
    "httpcore": logging.WARNING,
}

# uvicorn installs its own handlers (plain text, access log on a separate
# handler with propagate=False). Remove them so these loggers flow through the
# root handler like everything else.
_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access", "uvicorn.asgi")


def setup_logging(log_level: int = logging.INFO, json_format: bool = True) -> None:
    """
    Configure the root logger. Idempotent; call it as early as possible
    (the package ``__init__`` does) so import-time log lines are also JSON.
    """
    root = logging.getLogger()
    root.setLevel(log_level)

    # Remove any handlers added by imported libs before we got here
    for existing in root.handlers[:]:
        root.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(log_level)
    handler.setFormatter(
        JSONFormatter()
        if json_format
        else logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    )
    # Order matters: attach the run ID first, then scrub whatever is left
    handler.addFilter(RunIdFilter())
    handler.addFilter(ScrubFilter())
    root.addHandler(handler)

    for name in _UVICORN_LOGGERS:
        uv = logging.getLogger(name)
        uv.handlers.clear()
        uv.propagate = True
        uv.setLevel(logging.NOTSET)

    for name, level in _THIRD_PARTY_LEVELS.items():
        logging.getLogger(name).setLevel(level)


def get_logger(name: str) -> logging.Logger:
    """Return a standard Logger. Use logger.info/error/warning(msg, extra={...})."""
    return logging.getLogger(name)
