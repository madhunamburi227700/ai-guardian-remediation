"""
Run context: the ID that ties every log line of one agent run together.

A ``ContextVar`` holds the current run ID. ``telemetry.logging.RunIdFilter``
copies it onto every log record, so no call site has to pass it around.

The ID (always generated) is bound by ``RunContextMiddleware`` for the whole lifetime of an HTTP
request (including the streamed response body, which is where the agent runs),
and by the scheduler for each background job.

ContextVar propagation notes (why this works without extra plumbing):
  * ``await`` and ``asyncio.create_task`` / ``asyncio.to_thread`` keep/copy the
    current context, so the ID follows the agent into child tasks and threads.
  * ``ThreadPoolExecutor.submit`` does NOT copy the context; code that submits
    work to a plain executor must use ``contextvars.copy_context().run``
    (the scheduler does).
"""

import re
import uuid
from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Iterator, Optional

run_id_var: ContextVar[Optional[str]] = ContextVar("run_id", default=None)

# The business key for the whole conversation: the vulnerability_id for the
# remediation services (generate, every followup and apply share it), the
# trackID for false-positive runs. Unlike run_id (one per request) it is set
# by each API handler once the request body is validated.
track_id_var: ContextVar[Optional[str]] = ContextVar("track_id", default=None)

# The caller's own X-Request-ID (UI / gateway), kept separately from run_id.
# run_id is always generated here, so one run_id is exactly one request: a
# gateway that reuses a request ID, or a caller that sends someone else's, can
# not merge or pollute runs. The caller's value is logged as http.request.id.
request_id_var: ContextVar[Optional[str]] = ContextVar("request_id", default=None)

RUN_ID_HEADER = "x-run-id"
_REQUEST_ID_HEADER = b"x-request-id"
# Only accept sane caller-supplied IDs: the value is written to every log line.
_VALID_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def new_run_id() -> str:
    return uuid.uuid4().hex


def get_run_id() -> Optional[str]:
    return run_id_var.get()


def bind_track_id(track_id: Optional[str]) -> None:
    """Attach a track_id to every log line of the rest of this request.

    Call from an ``async def`` endpoint (not a sync one: sync endpoints run in a
    thread with a copied context, so the value would not propagate back).
    The middleware resets it when the request ends.
    """
    track_id_var.set(str(track_id) if track_id else None)


def set_run_id(run_id: str) -> Token:
    return run_id_var.set(run_id)


def reset_run_id(token: Token) -> None:
    run_id_var.reset(token)


@contextmanager
def run_context(run_id: Optional[str] = None) -> Iterator[str]:
    """Bind a run ID for the duration of a ``with`` block (generates one if omitted)."""
    run_id = run_id or new_run_id()
    token = run_id_var.set(run_id)
    try:
        yield run_id
    finally:
        run_id_var.reset(token)


class RunContextMiddleware:
    """Pure ASGI middleware: bind a run ID per HTTP request.

    Pure ASGI (not ``BaseHTTPMiddleware``) on purpose: it keeps the endpoint,
    the streamed response and this middleware in the same task, so the context
    variable is visible everywhere and streaming is never buffered.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        supplied = dict(scope.get("headers") or []).get(_REQUEST_ID_HEADER, b"")
        supplied = supplied.decode("latin-1", errors="ignore").strip()
        run_id = new_run_id()
        request_id = supplied if _VALID_REQUEST_ID.match(supplied) else None

        async def send_with_run_id(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                headers.append((RUN_ID_HEADER.encode(), run_id.encode()))
                message = {**message, "headers": headers}
            await send(message)

        token = run_id_var.set(run_id)
        track_token = track_id_var.set(None)
        request_token = request_id_var.set(request_id)
        try:
            await self.app(scope, receive, send_with_run_id)
        finally:
            request_id_var.reset(request_token)
            track_id_var.reset(track_token)
            run_id_var.reset(token)
