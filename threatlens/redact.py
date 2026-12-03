"""Remove secrets from text before it is logged, stored or published (issue #37).

Error messages travel: a collector's error goes to the log, to source_state.last_error,
to runs.notes, and from there into the public status.json. Nothing today puts a secret
in an error, but nothing guarantees it either, so every one of those places passes its
text through redact().

Two layers:
- the exact secret values this process was given (the password of DATABASE_URL and of
  every other *DATABASE_URL login address, NVD_API_KEY, GITHUB_TOKEN / GH_TOKEN, the
  backup passphrase), wherever they appear;
- shapes that are secrets whatever their value: credentials in a URL, key/token/password
  query parameters, Authorization headers, GitHub token formats.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any
from urllib.parse import unquote, urlsplit

MASK = "[redacted]"
SECRET_ENV = ("NVD_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "THREATLENS_BACKUP_PASSPHRASE",
              "CLOUDFLARE_API_TOKEN")  # pragma: allowlist secret
MIN_SECRET_LEN = 6   # shorter values are too likely to hit ordinary words

_PATTERNS = (
    # scheme://user:password@host  -> scheme://user:[redacted]@host  # pragma: allowlist secret
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s/]+@", re.I), r"\1" + MASK + "@"),
    # ?api_key=…, &token=…, password=…, apiKey: …
    (re.compile(r"(\b(?:api[_-]?key|apikey|access[_-]?token|token|password|passwd|secret|client[_-]?secret)"
                r"\s*[=:]\s*)[^\s&,;\"']+", re.I), r"\1" + MASK),
    # Authorization: Bearer …
    (re.compile(r"(\bauthorization\s*[:=]\s*(?:bearer|token|basic)?\s*)[^\s,;\"']+", re.I), r"\1" + MASK),
    # GitHub token formats
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), MASK),
    # Groq API keys (1.2)
    (re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"), MASK),
)


def _known_secrets() -> list[str]:
    values = [os.environ.get(name, "") for name in SECRET_ENV]
    # DATABASE_URL, READER_DATABASE_URL, RETENTION_DATABASE_URL, OWNER_DATABASE_URL, ...
    for name, dsn in os.environ.items():
        if not name.endswith("DATABASE_URL") or not dsn:
            continue
        try:
            password = urlsplit(dsn).password
        except ValueError:
            password = None
        if password:
            values += [password, unquote(password)]
    return sorted({v for v in values if len(v) >= MIN_SECRET_LEN}, key=len, reverse=True)


def redact(text: Any) -> Any:
    """`text` with secrets replaced by [redacted]. Non-strings are returned unchanged."""
    if not isinstance(text, str) or not text:
        return text
    for secret in _known_secrets():
        text = text.replace(secret, MASK)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def redact_deep(value: Any) -> Any:
    """redact() applied to every string inside dicts and lists (e.g. runs.notes)."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: redact_deep(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_deep(v) for v in value]
    return value


class RedactingFilter(logging.Filter):
    """Logging filter: formats the message once, redacts it, and drops the arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # a broken format string must not break logging
            return True
        record.msg, record.args = redact(message), ()
        if record.exc_info and not record.exc_text:
            record.exc_text = redact(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        return True


def install_logging_filter() -> None:
    """Attach the filter to every handler of the root logger (call after logging.basicConfig)."""
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())
