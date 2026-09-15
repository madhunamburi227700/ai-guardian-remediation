"""Regression tests for the request-body secret leak via validation errors.

Before the fix, a request missing required fields produced a 422 whose body
echoed the entire request payload (FastAPI's default handler serialises
``exc.errors()``, including an ``input`` field) — leaking the git ``token`` into
the HTTP response shown in the UI and into telemetry logs.
"""
import pytest
from fastapi.testclient import TestClient

from ai_guardian_remediation.main import app
from ai_guardian_remediation.telemetry.metrics import (
    scrub_secrets,
    _parse_list,
    _build_secret_key_re,
    _build_token_patterns,
)

client = TestClient(app)

# A realistic-looking (fake) GitHub token, shaped like the one that leaked.
_TOKEN = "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"


def test_422_response_does_not_echo_token():
    # Missing required fields (vulnerability_id, scan_id, ...) -> 422, but the
    # payload carries a git token that must never be reflected back.
    resp = client.post(
        "/sast-remediation/v1/fix?mode=generate",
        json={"token": _TOKEN, "platform": "github"},
    )
    assert resp.status_code == 422
    assert _TOKEN not in resp.text                 # the leak must be gone
    assert "ghp_" not in resp.text

    body = resp.json()
    assert "detail" in body
    # Still useful: the client learns which fields are invalid ...
    locs = [".".join(str(p) for p in e.get("loc", [])) for e in body["detail"]]
    assert any("vulnerability_id" in loc for loc in locs)
    # ... but no error carries the echoed request body.
    assert all("input" not in e and "ctx" not in e for e in body["detail"])


@pytest.mark.parametrize(
    "raw, must_not_contain",
    [
        ('{"token":"ghp_' + "A" * 30 + '"}', "ghp_"),
        ('{"sourceCodeToken":"github_pat_' + "B" * 30 + '"}', "github_pat_"),
        ('{"AWS_SECRET_ACCESS_KEY":"abc/secret+value=="}', "abc/secret"),
        ("authorization bearer sk-ant-oat01-" + "x" * 30, "sk-ant-"),
        ("using key AKIAIOSFODNN7EXAMPLE now", "AKIA"),
    ],
)
def test_scrub_secrets_redacts(raw, must_not_contain):
    out = scrub_secrets(raw)
    assert must_not_contain not in out
    assert "REDACTED" in out


def test_scrub_secrets_leaves_clean_text_untouched():
    clean = '{"status":"ok","route":"/sast-remediation/v1/fix"}'
    assert scrub_secrets(clean) == clean


# ── Config-driven extensibility (no code change needed to add patterns) ──────────

@pytest.mark.parametrize(
    "raw, expected",
    [
        ("", []),
        ("   ", []),
        ("a,b, c ", ["a", "b", "c"]),                       # comma list
        ('["glpat-x", "xoxb-y"]', ["glpat-x", "xoxb-y"]),   # JSON array
        ('["a,b", "c"]', ["a,b", "c"]),                     # JSON keeps commas intact
    ],
)
def test_parse_list_json_and_csv(raw, expected):
    assert _parse_list(raw) == expected


def test_extra_key_redacts_via_config_builder():
    # Simulate LOG_SCRUB_EXTRA_KEYS="apiKey"
    key_re = _build_secret_key_re(["token", "apiKey"])
    out = key_re.sub(r"\1***REDACTED***\2", '{"apiKey":"super-secret-value"}')
    assert "super-secret" not in out
    assert "REDACTED" in out


def test_extra_pattern_redacts_via_config_builder():
    # Simulate LOG_SCRUB_EXTRA_PATTERNS='["glpat-[A-Za-z0-9_-]{20,}"]'
    res = _build_token_patterns([r"glpat-[A-Za-z0-9_-]{20,}"])
    text = "gitlab token glpat-ABCDEFGHIJKLMNOPQRSTUV here"
    for rx in res:
        text = rx.sub("***REDACTED***", text)
    assert "glpat-" not in text
    assert "REDACTED" in text


def test_invalid_extra_pattern_is_skipped_not_fatal():
    # A bad operator-supplied regex must not break scrubbing.
    res = _build_token_patterns([r"valid-[0-9]+", r"("])  # second is invalid
    assert len(res) == 1
