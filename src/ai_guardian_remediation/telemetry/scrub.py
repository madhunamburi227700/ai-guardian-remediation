"""
Secret scrubbing for anything that is written to the logs.

Kept in its own module (no dependency on OpenTelemetry or on the logging
module) so that ``telemetry.logging`` can apply it as a logging filter on the
root handler, and ``telemetry.metrics`` can keep re-exporting ``scrub_secrets``.
"""

import json
import logging
import re

from ai_guardian_remediation.config import settings

logger = logging.getLogger(__name__)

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
    r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{16,}",  # Authorization: Bearer <token>
    # Authorization: Basic <base64> -- only in header form, so ordinary text such
    # as "basic authentication" is left alone (header, JSON and dict-repr forms)
    r"(?i)(?<=authorization: basic )[A-Za-z0-9+/=]{8,}",
    r'(?i)(?<=authorization": "basic )[A-Za-z0-9+/=]{8,}',
    r"(?i)(?<=authorization': 'basic )[A-Za-z0-9+/=]{8,}",
    r"(?i)(?<=authorization=basic )[A-Za-z0-9+/=]{8,}",
    # user:password@ in a URL. The password may contain @ but not a raw / (a raw /
    # is not valid there; it is sent as %2F), so a later @ in the path, as in
    # https://host:443/@types/x, is not mistaken for credentials.
    r"(?<=://)[^/\s:@]+:[^/\s]*(?=@)",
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
    # The closing quote must be the same character as the opening one, and an
    # escaped quote (\") does not end the value, so a ' inside a "..." value
    # (or the reverse) is redacted as part of the value instead of leaking.
    return re.compile(
        rf"""((["'])(?:{alternation})\2\s*:\s*(["']))(?:\\.|(?!\3)[^\\])*(\3)""",
        re.IGNORECASE,
    )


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
    s = _SECRET_KEY_RE.sub(r"\1***REDACTED***\4", s)
    for token_re in _SECRET_TOKEN_RES:
        s = token_re.sub("***REDACTED***", s)
    return s


def is_secret_key(name: str) -> bool:
    """True if a log field NAME marks its value as secret (e.g. extra={"token": ...}),
    using the same key list as the JSON-value scrubber."""
    lowered = name.lower()
    return lowered in _SECRET_KEY_NAMES or bool(_SECRET_KEY_SUFFIX_RE.search(lowered))


_SECRET_KEY_NAMES = frozenset(k.lower() for k in _secret_keys)

# Names that *end* in a secret word (access_token, client_secret, api_key,
# db_password, authorization ...). A suffix match, not a substring one, so
# harmless fields such as ``total_tokens`` are not redacted.
_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|authorization|credentials?|private[_-]?key)$"
)


# ── Dockerfile / image history text ────────────────────────────────────────────
# History lines and image environment variables hold secrets in shell forms that the log
# scrubber above does not know: NAME=value and --password value. They are handled here, kept
# apart from scrub_secrets so ordinary log text such as "total_tokens=5" is not changed.
# The parts around the keyword are bounded (a name is never this long): an unbounded prefix makes the match
# quadratic on a long string of name characters, and the text comes from the scanned image.
_SHELL_SECRET_NAME = (
    r"[A-Za-z0-9_.\-]{0,256}(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|credential|auth)[A-Za-z0-9_.\-]{0,256}"
)
# The longest image text that is scrubbed; more is cut.
MAX_IMAGE_TEXT_LENGTH = 20_000
_SHELL_SECRET_PATTERNS = [
    # NAME=value, NAME="value", --name value, --name=value
    (re.compile(rf"(?i)(\b{_SHELL_SECRET_NAME}\s*=\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1***"),
    (re.compile(rf"(?i)(--{_SHELL_SECRET_NAME}\s+)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1***"),
]


def scrub_image_text(text: str) -> str:
    """Hide secrets in an image history line, entrypoint, cmd or label: everything scrub_secrets
    hides, plus the shell forms above."""
    text = scrub_secrets((text or "")[:MAX_IMAGE_TEXT_LENGTH])
    for pattern, replacement in _SHELL_SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def scrub_image_env(env) -> list:
    """Hide the value of every secret variable of an image environment (a list of NAME=value)."""
    scrubbed = []
    for item in env or []:
        name, sep, _ = str(item).partition("=")
        scrubbed.append(f"{name}=***" if sep and is_secret_key(name) else scrub_image_text(str(item)))
    return scrubbed
