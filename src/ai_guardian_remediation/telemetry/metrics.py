"""
HTTP telemetry metrics and ASGI middleware.

Streaming-safe design (unchanged from original):
- receive passed through unchanged — never buffered.
- send_wrapper forwards every chunk to the client immediately (forward-first).
- Streaming detected conservatively: any response without Content-Length
  is treated as streaming. Metrics fire on the final body chunk via
  asyncio.get_running_loop().call_soon() — never blocking the response path.
- Non-streaming metrics recorded synchronously after app() returns (safe,
  since app() returns immediately once the single body chunk is sent).

OTel instrument note:
  Histograms don't take bucket lists at creation time in the OTel API.
  Buckets are configured on the collector (view / explicit_bucket_histogram).
  See otel-collector-config.yaml for the recommended bucket sets.
"""

import asyncio
import json
import logging
import re
import time
from typing import Any, Callable, Optional

from ai_guardian_remediation.config import settings

from opentelemetry.metrics import Counter, Histogram

logger = logging.getLogger(__name__)

# ── Instrument handles (module-level, initialised once) ───────────────────────
_requests_total:      Optional[Counter]   = None
_request_duration:    Optional[Histogram] = None
_http_errors_total:   Optional[Counter]   = None
_http_error_body_size: Optional[Histogram] = None
_remediation_events_total: Optional[Counter] = None
_metrics_ready = False


def init_metrics(meter_provider=None) -> None:
    """
    Create OTel metric instruments from the supplied MeterProvider.
    meter_provider must be a real opentelemetry.sdk.metrics.MeterProvider —
    it is no longer optional (unlike the old Prometheus version).
    """
    global _requests_total, _request_duration
    global _http_errors_total, _http_error_body_size, _metrics_ready
    global _remediation_events_total

    if _metrics_ready:
        return

    if meter_provider is None:
        raise ValueError(
            "meter_provider is required — pass provider.meter_provider from initialize()"
        )

    try:
        meter = meter_provider.get_meter(
            name="ai-guardian-remediation",
            version="1.0.0",
        )

        _requests_total = meter.create_counter(
            name="http_requests_total",
            description="Total number of HTTP requests received",
            unit="1",
        )

        _request_duration = meter.create_histogram(
            name="http_request_duration_seconds",
            description="HTTP request latency in seconds",
            unit="s",
        )

        _http_errors_total = meter.create_counter(
            name="http_errors_total",
            description="HTTP error responses (4xx and 5xx)",
            unit="1",
        )

        _http_error_body_size = meter.create_histogram(
            name="http_error_body_size_bytes",
            description="Size of HTTP error response bodies in bytes",
            unit="By",
        )

        _remediation_events_total = meter.create_counter(
            name="remediation_events_total",
            description="Remediation lifecycle events by event type and scan category",
            unit="1",
        )

        _metrics_ready = True
        logger.info("OTel metric instruments created")

    except Exception as exc:
        # Roll back any instruments created before the failure so a later
        # retry of init_metrics() starts from a clean slate instead of
        # risking duplicate same-named instruments on the meter.
        _requests_total = None
        _request_duration = None
        _http_errors_total = None
        _http_error_body_size = None
        _remediation_events_total = None
        _metrics_ready = False
        logger.error(f"Failed to create OTel metric instruments: {exc}")
        raise


# ── Helpers ───────────────────────────────────────────────────────────────────

def truncate(s: str, n: int = 512) -> str:
    if len(s) <= n:
        return s
    return s[:n] + "…"


# ── Secret scrubbing (config-driven) ───────────────────────────────────────────
# Built-in defaults; operators extend these via LOG_SCRUB_EXTRA_KEYS /
# LOG_SCRUB_EXTRA_PATTERNS (see config.py) so new secret shapes can be redacted
# without a code change.
_DEFAULT_SECRET_KEYS = [
    "token", "sourceCodeToken", "password", "secret",
    "aws_secret_access_key", "aws_access_key_id",
]
_DEFAULT_SECRET_PATTERNS = [
    r"gh[pousr]_[A-Za-z0-9]{20,}",   # GitHub PAT / OAuth / server / refresh
    r"github_pat_[A-Za-z0-9_]{20,}",  # GitHub fine-grained PAT
    r"sk-ant-[A-Za-z0-9\-_]{20,}",    # Anthropic key / OAuth token
    r"AKIA[0-9A-Z]{16}",              # AWS access key id
]


def _parse_list(raw: str) -> list:
    """Parse a config value into a list: JSON array (preferred, so entries may
    contain commas) with a plain comma-separated fallback. Empty -> []."""
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        val = json.loads(raw)
        if isinstance(val, list):
            return [str(x).strip() for x in val if str(x).strip()]
    except (ValueError, TypeError):
        pass
    return [item.strip() for item in raw.split(",") if item.strip()]


def _build_secret_key_re(keys: list) -> "re.Pattern":
    """Regex that matches "<key>":"<value>" (any whitespace) so the value can be
    redacted while the key stays for context. Keys are escaped (treated literally)."""
    alternation = "|".join(re.escape(k) for k in keys)
    return re.compile(rf'("(?:{alternation})"\s*:\s*")[^"]*(")', re.IGNORECASE)


def _build_token_patterns(patterns: list) -> list:
    """Compile token-shape regexes, skipping (with a warning) any that are invalid
    so one bad operator-supplied pattern can't break all scrubbing."""
    compiled = []
    for p in patterns:
        try:
            compiled.append(re.compile(p))
        except re.error as exc:
            logger.warning("Ignoring invalid LOG_SCRUB pattern %r: %s", p, exc)
    return compiled


_secret_keys = _DEFAULT_SECRET_KEYS + _parse_list(settings.LOG_SCRUB_EXTRA_KEYS)
_SECRET_KEY_RE = _build_secret_key_re(_secret_keys)
_SECRET_TOKEN_RES = _build_token_patterns(
    _DEFAULT_SECRET_PATTERNS + _parse_list(settings.LOG_SCRUB_EXTRA_PATTERNS)
)


def scrub_secrets(s: str) -> str:
    """Redact secrets from a string before it is logged.

    Belt-and-suspenders for the log path: even though the request body is no
    longer echoed in error responses, any other error text (e.g. a 500 whose
    detail stringifies a payload) must not leak credentials into stdout logs.
    Patterns are the built-in defaults plus anything configured via
    LOG_SCRUB_EXTRA_KEYS / LOG_SCRUB_EXTRA_PATTERNS.
    """
    s = _SECRET_KEY_RE.sub(r"\1***REDACTED***\2", s)
    for token_re in _SECRET_TOKEN_RES:
        s = token_re.sub("***REDACTED***", s)
    return s


def is_metrics_ready() -> bool:
    return _metrics_ready


def _route_label(scope: dict) -> str:
    """
    Prefer the templated route path (e.g. "/scan/{id}") over the raw
    resolved request path (e.g. "/scan/8f3a...") to avoid unbounded
    Prometheus label cardinality from path parameters.

    Starlette/FastAPI populate scope["route"] with a Route object that has
    a .path attribute once routing has resolved — but this may not be set
    yet on some ASGI paths (e.g. before routing completes, or for raw ASGI
    apps without a router), so fall back to scope["path"].
    """
    route = scope.get("route")
    if route is not None and getattr(route, "path", None):
        return route.path
    return scope.get("path", "/")


def record_remediation_event(event_name: str, agent_type: str = "unknown") -> None:
    """Increment the remediation event counter. Safe no-op if metrics aren't ready."""
    if not _metrics_ready or _remediation_events_total is None:
        logger.warning(
            "Dropped remediation metric (metrics not ready yet): event=%s agent_type=%s",
            event_name,
            agent_type,
        )
        return

    logger.info(
        "Recording remediation metric: event=%s agent_type=%s",
        event_name,
        agent_type,
    )

    try:
        _remediation_events_total.add(1, {"event": event_name, "agent_type": agent_type})
    except Exception as exc:
        logger.warning(f"Failed to record remediation event metric: {exc}")


# ── Core record function ──────────────────────────────────────────────────────

def _record_metrics(
    method:       str,
    path:         str,
    status_code:  int,
    duration:     float,
    error_body:   bytes,
    headers_raw:  dict,
    query_string: str,
    remote_addr:  str,
) -> None:
    """
    Pure sync — OTel in-process counters/histograms involve no IO.
    Safe to call directly or via loop.call_soon().
    """
    attrs = {
        "method": method,
        "route":  path,
        "status": str(status_code),
    }

    try:
        # Every request
        _requests_total.add(1, attrs)
        _request_duration.record(duration, attrs)

        # Errors only (4xx / 5xx)
        if status_code >= 400:
            _http_errors_total.add(1, attrs)
            _http_error_body_size.record(len(error_body), attrs)

            logger.error(
                "api_error",
                extra={
                    "method":      method,
                    "route":       path,
                    "path":        path,
                    "query":       query_string,
                    "status":      status_code,
                    "latency_ms":  int(duration * 1000),
                    "user_agent":  headers_raw.get(b"user-agent", b"").decode("utf-8", errors="ignore"),
                    "remote_addr": remote_addr,
                    "request_id":  headers_raw.get(b"x-request-id", b"").decode("utf-8", errors="ignore"),
                    # req_body intentionally omitted — receive is not buffered
                    "resp_body":   truncate(scrub_secrets(error_body.decode("utf-8", errors="ignore")), 512),
                },
            )

    except Exception as exc:
        # Never let metric recording crash the request path
        logger.warning(f"Failed to record metrics: {exc}")


# ── ASGI Middleware ───────────────────────────────────────────────────────────

class TelemetryMiddleware:

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict, receive: Callable, send: Callable):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Skip instrumenting the health endpoint — keeps cardinality low
        if scope.get("path") in ("/healthz", "/metrics"):
            await self.app(scope, receive, send)
            return

        if not _metrics_ready:
            await self.app(scope, receive, send)
            return

        start_time  = time.monotonic()
        status_code = 500
        # Conservative: treat as streaming unless Content-Length is explicitly set.
        # Ensures StreamingResponse / SSE / remediation streams never block.
        is_streaming       = True
        error_body_chunks: list[bytes] = []
        error_body_size    = 0  # scalar avoids O(n) sum per chunk

        # Capture loop reference now — safe inside an async context (Python 3.10+)
        loop = asyncio.get_running_loop()

        async def send_wrapper(message: dict) -> None:
            nonlocal status_code, error_body_size, is_streaming

            if message["type"] == "http.response.start":
                status_code  = message["status"]
                headers      = dict(message.get("headers", []))
                is_streaming = b"content-length" not in headers

            elif message["type"] == "http.response.body" and status_code >= 400:
                chunk = message.get("body", b"")
                if chunk and error_body_size < 8192:   # cap error body at 8 KB
                    error_body_chunks.append(chunk)
                    error_body_size += len(chunk)

            # ↓ Forward to client FIRST — never hold back chunks
            await send(message)

            # Fire metrics on the final chunk for streaming responses.
            # call_soon() schedules on the next event-loop tick — after this
            # coroutine yields, so it never adds latency to the stream.
            if (
                message["type"] == "http.response.body"
                and not message.get("more_body", False)
                and is_streaming
            ):
                duration   = time.monotonic() - start_time
                error_body = b"".join(error_body_chunks)
                loop.call_soon(
                    _record_metrics,
                    scope.get("method", "UNKNOWN"),
                    _route_label(scope),
                    status_code,
                    duration,
                    error_body,
                    dict(scope.get("headers", [])),
                    scope.get("query_string", b"").decode("utf-8", errors="ignore"),
                    (scope.get("client") or [""])[0],
                )

        await self.app(scope, receive, send_wrapper)

        # Non-streaming: app() returns immediately after the single body chunk,
        # so recording here is safe and adds zero latency.
        if not is_streaming:
            _record_metrics(
                method       = scope.get("method", "UNKNOWN"),
                path         = _route_label(scope),
                status_code  = status_code,
                duration     = time.monotonic() - start_time,
                error_body   = b"".join(error_body_chunks),
                headers_raw  = dict(scope.get("headers", [])),
                query_string = scope.get("query_string", b"").decode("utf-8", errors="ignore"),
                remote_addr  = (scope.get("client") or [""])[0],
            )


def add_fastapi_telemetry(app: Any) -> None:
    app.add_middleware(TelemetryMiddleware)