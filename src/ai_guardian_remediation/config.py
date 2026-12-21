import math
import os
from dotenv import load_dotenv

load_dotenv()


def _text_env(name: str, default: str) -> str:
    """An environment variable, or the default when it is unset, empty or only spaces (a Helm value
    rendered as "" must not become a blank commit identity, which git rejects)."""
    return (os.getenv(name) or "").strip() or default


def _positive_float_env(name: str, default: float) -> float:
    """Read a positive, finite float from the environment; fail fast at import."""
    raw = os.getenv(name, str(default))
    try:
        value = float(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be a number of seconds, got {raw!r}") from None
    if not math.isfinite(value) or value <= 0:
        raise RuntimeError(
            f"{name} must be a finite number greater than 0, got {raw!r}"
        )
    return value


# Stuff from the .env file comes here
# Add more things here
class Settings:
    DATABASE_URL = os.getenv("DATABASE_URL")  # The PostgreSQL connection string
    REMEDIATION_AGENT = os.getenv("REMEDIATION_AGENT", "claude_code")
    CLAUDE_CODE_MODEL = os.getenv("CLAUDE_CODE_MODEL", "claude-sonnet-4-6")
    SEND_EMAIL_NOTIFICATIONS = (
        os.getenv("SEND_EMAIL_NOTIFICATIONS", "false").lower() == "true"
    )
    DB_ENABLED = os.getenv("DB_ENABLED", "false").lower() == "true"
    CSPM_ENABLED = os.getenv("CSPM_ENABLED", "false").lower() == "true"
    CSPM_RAG_ENABLED = os.getenv("CSPM_RAG_ENABLED", "false").lower() == "true"
    CSPM_MCP_BASE_URL = os.getenv("CSPM_MCP_BASE_URL", "http://localhost:8082")
    CSPM_MCP_TIMEOUT_SECONDS = int(os.getenv("CSPM_MCP_TIMEOUT_SECONDS", "30"))
    TRACE_TO_LANGFUSE = os.getenv("TRACE_TO_LANGFUSE", "false").lower() == "true"

    # The git author of a remediation commit when the host cannot say who owns the token (AR-948).
    # On GitHub the author is the token's owner instead, so the commit links to the same account
    # that opens the pull request.
    GIT_COMMIT_AUTHOR_NAME = _text_env("GIT_COMMIT_AUTHOR_NAME", "AI Guardian Remediation")
    GIT_COMMIT_AUTHOR_EMAIL = _text_env(
        "GIT_COMMIT_AUTHOR_EMAIL", "ai-guardian-remediation@opsmx.io"
    )

    # v2 remediation: where the caller's source code is mounted in the container.
    # A request names a path relative to this folder; the service reads it and never writes to it.
    # The mount must be read-only (see manifests/deployment.yaml).
    SOURCE_CODE_ROOT = _text_env("SOURCE_CODE_ROOT", "/source-code")

    # Logging. JSON logging is always on (it feeds Elasticsearch) and is NOT tied to
    # TELEMETRY_ENABLED, which only controls OTEL metrics.
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

    # OTEL settings
    TELEMETRY_ENABLED = os.getenv("TELEMETRY_ENABLED", "false").lower() == "true"
    OTEL_ENDPOINT = os.getenv(
        "OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4317"
    )
    OTEL_INTERVAL_MS = int(os.getenv("OTEL_METRIC_EXPORT_INTERVAL", "15000"))

    # Log-scrubbing — extend secret redaction WITHOUT a code change. Values here are
    # ADDED to the built-in defaults (git tokens, AWS keys, sensitive JSON keys).
    #   LOG_SCRUB_EXTRA_KEYS:     extra JSON key names whose values get redacted,
    #                             e.g. "apiKey,x-api-key,private_key"
    #   LOG_SCRUB_EXTRA_PATTERNS: extra regexes matching token shapes to redact,
    #                             a JSON array (preferred, handles commas) e.g.
    #                             ["glpat-[A-Za-z0-9_-]{20,}","xoxb-[0-9A-Za-z-]+"]
    #                             or a plain comma-separated list.
    LOG_SCRUB_EXTRA_KEYS = os.getenv("LOG_SCRUB_EXTRA_KEYS", "")
    LOG_SCRUB_EXTRA_PATTERNS = os.getenv("LOG_SCRUB_EXTRA_PATTERNS", "")

    # SCA false-positive: max seconds to wait for one component's agent analysis.
    # A stalled tool/model call for a single component no longer hangs the whole
    # run — it times out, that component is left unanalyzed (retried on rescan),
    # and the run completes so /status resolves.
    FP_SCA_COMPONENT_TIMEOUT_S = int(os.getenv("FP_SCA_COMPONENT_TIMEOUT_S", "300"))

    # False-positive fan-out: max per-unit analyses (one Claude subprocess each)
    # in flight at once. Bounds concurrency so parallel bursts don't trip the LLM
    # provider's rate/usage limits and resource use stays capped. Keep conservative
    # by default; FP_MAX_CONCURRENCY=1 reproduces the old sequential behavior exactly
    # (a safe kill-switch). Verdict writes reuse the run's single DB session (the
    # fan-out never has two tasks writing at the same time — see the pipeline), so
    # the cap does not consume extra pooled connections.
    #
    # Must be >= 1: a value of 0 leaves asyncio.Semaphore with no permits, so every
    # task would block forever at `async with sem` and the run would hang in
    # in_progress. Reject it at load time so a misconfiguration fails at deploy.
    FP_MAX_CONCURRENCY = int(os.getenv("FP_MAX_CONCURRENCY", "5"))
    if FP_MAX_CONCURRENCY < 1:
        raise ValueError("FP_MAX_CONCURRENCY must be >= 1")

    # heartbeat mechanism for agents (seconds, may be fractional; validated at startup)
    REMEDIATION_HEARTBEAT_INTERVAL = _positive_float_env(
        "REMEDIATION_HEARTBEAT_INTERVAL", 30
    )

settings = Settings()
