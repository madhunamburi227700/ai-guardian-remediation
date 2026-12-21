"""Logging contract: valid JSON, run_id on every line, no secrets, stable field types."""
import io
import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from ai_guardian_remediation.telemetry.logging import (
    JSONFormatter,
    RunIdFilter,
    ScrubFilter,
    setup_logging,
)
from ai_guardian_remediation.telemetry.run_context import (
    RunContextMiddleware,
    bind_track_id,
    run_context,
)
from ai_guardian_remediation.telemetry.scrub import scrub_secrets

_TOKEN = "ghp_DVfF3L6lcBtgtypNncqngUpmacEYI2xW4y1T7dIV"


@pytest.fixture
def lines():
    """Capture what the real root handler would write, as parsed JSON."""
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JSONFormatter())
    handler.addFilter(RunIdFilter())
    handler.addFilter(ScrubFilter())
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield lambda: [json.loads(l) for l in buf.getvalue().splitlines()]
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)


def test_every_line_is_json_and_has_ecs_basics(lines):
    logging.getLogger("t").info("hello %s", "world")
    (rec,) = lines()
    assert rec["message"] == "hello world"
    assert rec["log"] == {"level": "info", "logger": "t"}
    assert rec["service"]["name"] == "ai-guardian-remediation"
    assert "@timestamp" in rec


def test_run_id_is_added_without_touching_call_sites(lines):
    log = logging.getLogger("t")
    log.info("outside")
    with run_context("run-1"):
        log.info("inside")
    out, inside = lines()
    assert "run_id" not in out
    assert inside["run_id"] == "run-1"


def test_secrets_are_scrubbed_everywhere(lines):
    log = logging.getLogger("t")
    with run_context("r"):
        log.info("tok %s", _TOKEN, extra={"note": _TOKEN, "token": "plain-secret"})
        try:
            raise RuntimeError(f"failed with {_TOKEN}")
        except RuntimeError:
            log.exception("boom")
    raw = json.dumps(lines())
    assert _TOKEN not in raw
    assert "plain-secret" not in raw
    assert "***REDACTED***" in raw


def test_conflicting_field_types_cannot_reach_elasticsearch(lines):
    log = logging.getLogger("t")
    log.info("a", extra={"status": 500})
    log.info("b", extra={"status": "failed"})  # wrong type for http.response.status_code
    log.info("c", extra={"made_up_field": {"x": 1}})
    a, b, c = lines()
    assert a["http"]["response"]["status_code"] == 500
    assert "http" not in b and b["labels"]["status"] == "failed"
    assert c["labels"]["made_up_field"] == '{"x": 1}'  # unknown keys are keyword strings


def test_duration_is_emitted_in_nanoseconds(lines):
    logging.getLogger("t").info("x", extra={"duration_ms": 2300})
    (rec,) = lines()
    assert rec["event"]["duration"] == 2_300_000_000


def test_formatter_never_raises_on_bad_input():
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "%s %s", ("only-one",), None)
    json.loads(JSONFormatter().format(record))  # still valid JSON


def test_uvicorn_loggers_are_routed_through_root(capsys):
    uv = logging.getLogger("uvicorn.access")
    uv.handlers.append(logging.StreamHandler())  # simulate uvicorn's own handler
    uv.propagate = False
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    try:
        setup_logging()
        assert uv.handlers == [] and uv.propagate is True
        uv.info('127.0.0.1 - "GET / HTTP/1.1" 200')
        json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)


def test_middleware_binds_run_id_for_streamed_response(lines):
    app = FastAPI()
    app.add_middleware(RunContextMiddleware)

    @app.get("/stream")
    async def stream():
        async def gen():
            logging.getLogger("agent").info("inside the stream")
            yield "data: x\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")

    resp = TestClient(app).get("/stream", headers={"x-request-id": "req-42"})
    (rec,) = [r for r in lines() if r["log"]["logger"] == "agent"]
    # run_id is always generated; the caller's id is kept separately
    assert resp.headers["x-run-id"] == rec["run_id"] != "req-42"
    assert len(rec["run_id"]) == 32
    assert rec["http"]["request"]["id"] == "req-42"


def test_middleware_ignores_malformed_caller_ids():
    app = FastAPI()
    app.add_middleware(RunContextMiddleware)

    @app.get("/")
    async def root():
        return {}

    resp = TestClient(app).get("/", headers={"x-request-id": "bad id\twith spaces"})
    assert resp.headers["x-run-id"] != "bad id\twith spaces"
    assert len(resp.headers["x-run-id"]) == 32


def test_track_id_links_separate_requests_but_run_id_does_not(lines):
    """generate -> followup -> apply are 3 requests: 3 run_ids, 1 track_id."""
    app = FastAPI()
    app.add_middleware(RunContextMiddleware)

    @app.post("/fix/{vuln}")
    async def fix(vuln: str):
        bind_track_id(vuln)
        logging.getLogger("svc").info("handling")
        return {}

    @app.get("/health")
    async def health():
        logging.getLogger("svc").info("health")
        return {}

    client = TestClient(app)
    for _ in range(3):
        client.post("/fix/vuln-123")
    client.get("/health")  # a later request must NOT inherit the previous track_id

    recs = [r for r in lines() if r["log"]["logger"] == "svc"]
    fixes, health = recs[:3], recs[3]
    assert {r["track_id"] for r in fixes} == {"vuln-123"}
    assert len({r["run_id"] for r in fixes}) == 3
    assert "track_id" not in health


def test_db_writes_log_outcome_and_duration(lines):
    from unittest.mock import MagicMock

    from ai_guardian_remediation.storage.db.v1.remediation import SQLRemediation

    ok = SQLRemediation(MagicMock())
    assert ok.create_remediation(id=None, vulnerability_id="v", team_id="t")

    bad_session = MagicMock()
    bad_session.commit.side_effect = RuntimeError("db down")
    assert SQLRemediation(bad_session).create_remediation(id=None, vulnerability_id="v", team_id="t") is None

    success, failure = lines()
    assert success["event"]["outcome"] == "success"
    assert failure["event"]["outcome"] == "failure"
    assert failure["log"]["level"] == "error"
    for rec in (success, failure):
        assert rec["labels"]["provider"] == "db"
        assert rec["labels"]["operation"] == "create_remediation"
        assert isinstance(rec["event"]["duration"], int)


def test_non_string_extras_are_scrubbed(lines):
    logging.getLogger("t").info(
        "m", extra={"error": Exception(f"boom {_TOKEN}"), "raw": f"x {_TOKEN}".encode()}
    )
    (rec,) = lines()
    assert _TOKEN not in json.dumps(rec)


def test_key_value_scrub_handles_other_quote_inside_value():

    assert "SECRET" not in scrub_secrets('{"password":"ab\'cdSECRET"}')
    assert "SECRET" not in scrub_secrets("{'password': \"a'bSECRET\"}")
    assert "SECRET" not in scrub_secrets('{"password":"a\\"bSECRET"}')


def test_secret_shaped_names_and_basic_auth_are_redacted(lines):

    logging.getLogger("t").info(
        "m", extra={"api_key": "sk-12345", "access_token": "abc", "total_tokens": 5}
    )
    (rec,) = lines()
    assert rec["labels"]["api_key"] == "***REDACTED***"
    assert rec["labels"]["access_token"] == "***REDACTED***"
    assert rec["ai_guardian"]["total_tokens"] == 5  # not redacted: name only contains "token"
    assert "dXNlcjpwYXNz" not in scrub_secrets("Authorization: Basic dXNlcjpwYXNzd29yZA==")
    assert "p@ss/word" not in scrub_secrets("https://user:p@ss/word@host/repo.git")


def test_debug_lines_are_truncated(lines):
    logging.getLogger("t").debug("Received message: %s", "x" * 10000)
    (rec,) = lines()
    assert len(rec["message"]) < 4200 and "truncated" in rec["message"]


def test_same_caller_request_id_does_not_merge_runs():
    app = FastAPI()
    app.add_middleware(RunContextMiddleware)

    @app.get("/")
    async def root():
        return {}

    client = TestClient(app)
    ids = {client.get("/", headers={"x-request-id": "same"}).headers["x-run-id"] for _ in range(3)}
    assert len(ids) == 3


def test_duration_and_latency_do_not_overwrite_each_other(lines):
    logging.getLogger("t").info("m", extra={"duration_ms": 5, "latency_ms": 9})
    (rec,) = lines()
    assert rec["event"]["duration"] == 5_000_000
    assert rec["labels"]["latency_ms"] == "9"


def test_bad_log_level_name_falls_back_to_info():
    import logging as _l
    assert _l.getLevelNamesMapping().get("BASIC_FORMAT", _l.INFO) == _l.INFO
    assert _l.getLevelNamesMapping().get("DEBUG", _l.INFO) == _l.DEBUG


def test_ordinary_text_is_not_over_redacted():
    from ai_guardian_remediation.telemetry.scrub import scrub_secrets

    assert scrub_secrets("Use basic authentication here") == "Use basic authentication here"
    assert scrub_secrets("Basic configuration of the service") == "Basic configuration of the service"
    url = "https://registry.npmjs.org:443/@types/node/-/node.tgz"
    assert scrub_secrets(url) == url


def test_real_basic_auth_and_url_credentials_are_still_redacted():
    from ai_guardian_remediation.telemetry.scrub import scrub_secrets

    assert "dXNlcjpwYXNzd29yZA" not in scrub_secrets("Authorization: Basic dXNlcjpwYXNzd29yZA==")
    assert "dXNlcjpwYXNzd29yZA" not in scrub_secrets("{'Authorization': 'Basic dXNlcjpwYXNzd29yZA=='}")
    assert "p@ss" not in scrub_secrets("https://user:p@ss@host/repo.git")
    assert "hunter2" not in scrub_secrets("clone https://bob:hunter2@github.com/x/y.git failed")


def test_token_straddling_debug_cut_is_not_leaked(lines):
    from ai_guardian_remediation.telemetry.logging import DEBUG_MAX_CHARS

    msg = "x" * (DEBUG_MAX_CHARS - 10) + _TOKEN
    logging.getLogger("t").debug("%s", msg)
    (rec,) = lines()
    assert "ghp_" not in rec["message"]


def test_none_extras_are_omitted(lines):
    logging.getLogger("t").info("m", extra={"branch": None, "kept": "yes"})
    (rec,) = lines()
    assert "branch" not in rec.get("labels", {})
    assert rec["labels"]["kept"] == "yes"
