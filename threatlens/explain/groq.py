"""Groq API client: the backup model when Gemini is busy, out of quota or missing (1.2).

Optional: without GROQ_API_KEY nothing here runs and ThreatLens works as before. Each copy uses
its owner's own free key (console.groq.com); a key is never shared, put in a page or logged.

Groq speaks the OpenAI chat format. Free-plan facts measured on 2026-12-03 for qwen/qwen3.8-27b:
30 requests and 8K tokens a minute, 1,000 requests and 200K tokens a day, and an output limit of
1,000 tokens a minute that the limits page does not show. So: one item per call (a batch of five
answers needs about 2,500 output tokens), MAX_OUTPUT_TOKENS below that limit, and the explain
loop waits MIN_GAP seconds between Groq calls. Every answer carries what Groq says is left today
(x-ratelimit-remaining-* headers); the monitoring shows it.

Errors are the shared ones (llm.py): 429 -> QuotaReached, 404 -> ModelMissing, the rest
ModelError. The key travels only in the Authorization header.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any, Callable

import httpx

from .. import http
from . import llm
from .llm import Answer

log = logging.getLogger(__name__)

API_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_MODEL = "qwen/qwen3.8-27b"   # GROQ_MODEL overrides
TIMEOUT = httpx.Timeout(60.0, connect=10.0)
MAX_OUTPUT_TOKENS = 900       # under the 1,000 output tokens a minute of the free plan
MAX_ANSWER_BYTES = 64 * 1024
MIN_GAP = 30.0                # seconds between calls: about two answers a minute fit the output limit
_THINK = re.compile(r"<think>.*?</think>", re.S)


class GroqError(llm.ModelError):
    """A call failed for good. The message never contains the key or the answer text."""


class QuotaReached(GroqError, llm.QuotaReached):
    """HTTP 429: the minute or day limit is reached; stop for this run."""


class ModelMissing(GroqError, llm.ModelMissing):
    """HTTP 404: the model name is wrong or withdrawn."""


def enabled() -> bool:
    return bool(os.environ.get("GROQ_API_KEY", "").strip())


def api_key() -> str:
    key = os.environ.get("GROQ_API_KEY", "").strip()
    if not key:
        raise GroqError("GROQ_API_KEY is not set")
    return key


def model_name() -> str:
    return os.environ.get("GROQ_MODEL", "").strip() or DEFAULT_MODEL


def request_body(system: str, user: str, schema: dict[str, Any], model: str) -> dict[str, Any]:
    """The OpenAI-style body. Groq has no response schema like Gemini's, so the schema is added to
    the instructions (the answer is still checked by explain.validate, whatever the model says)."""
    body: dict[str, Any] = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": MAX_OUTPUT_TOKENS,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system + "\n\nThe JSON must follow this schema exactly:\n"
                                         + json.dumps(schema, separators=(",", ":"))},
            {"role": "user", "content": user},
        ],
    }
    if model.startswith("qwen/"):
        body["reasoning_effort"] = "none"   # answer directly: no hidden thinking eating the output limit
    return body


def _int_header(r: httpx.Response, name: str) -> int | None:
    try:
        return int(r.headers.get(name, ""))
    except ValueError:
        return None


def answer_of(payload: Any, model: str, r: httpx.Response | None = None) -> Answer:
    """Pull the text out of a chat completion, or raise GroqError."""
    if not isinstance(payload, dict):
        raise GroqError("response is not a JSON object")
    choices = payload.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        raise GroqError("no choice in response")
    choice = choices[0]
    if choice.get("finish_reason") not in (None, "stop"):
        raise GroqError(f"answer not finished: {choice.get('finish_reason')}")
    text = _THINK.sub("", str((choice.get("message") or {}).get("content") or "")).strip()
    if not text:
        raise GroqError("empty answer")
    usage = payload.get("usage") or {}
    return Answer(text=text, model=str(payload.get("model") or model), provider="groq",
                  input_tokens=usage.get("prompt_tokens"), output_tokens=usage.get("completion_tokens"),
                  remaining_requests=_int_header(r, "x-ratelimit-remaining-requests") if r is not None else None,
                  remaining_tokens=_int_header(r, "x-ratelimit-remaining-tokens") if r is not None else None)


def generate(system: str, user: str, schema: dict[str, Any], *, client: httpx.Client | None = None,
             model: str | None = None, attempts: int = 3, sleep: Callable[[float], None] = time.sleep) -> Answer:
    """One chat completion. Retries a 5xx or network error; a 429 or 404 stops at once."""
    model = model or model_name()
    headers = {"Authorization": f"Bearer {api_key()}", "Content-Type": "application/json"}
    body = request_body(system, user, schema, model)
    own = client is None
    c = client or http.client(timeout=TIMEOUT)
    try:
        for attempt in range(1, attempts + 1):
            try:
                r = c.post(API_URL, json=body, headers=headers)
            except httpx.HTTPError as exc:
                if attempt == attempts:
                    raise GroqError(f"{type(exc).__name__} after {attempt} attempt(s)") from None
                sleep(http.backoff_delay(attempt, base=4.0))
                continue
            if r.status_code == 429:
                raise QuotaReached("HTTP 429: Groq limit reached")
            if r.status_code == 404:
                raise ModelMissing(f"HTTP 404: model {model} is not available to this key")
            if r.status_code >= 500 and attempt < attempts:
                sleep(http.backoff_delay(attempt, base=4.0))
                continue
            if r.status_code >= 400:
                raise GroqError(f"HTTP {r.status_code} from model {model}")
            if len(r.content) > MAX_ANSWER_BYTES:
                raise GroqError(f"answer larger than {MAX_ANSWER_BYTES} bytes")
            try:
                payload = r.json()
            except ValueError:
                raise GroqError("response is not JSON") from None
            return answer_of(payload, model, r)
    finally:
        if own:
            c.close()
    raise AssertionError("unreachable")  # pragma: no cover
