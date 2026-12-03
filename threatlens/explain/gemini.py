"""Gemini API client for Stage 4 (design choice 2026-11-26: Gemini free tier, key GEMINI_API_KEY).

One call = one item, or a small batch of items (explain --batch). The key travels in the x-goog-api-key header, never in the URL, so it
cannot end up in a logged URL. Free-tier limits are not published in advance (they show only
in AI Studio), so the client treats HTTP 429 as "daily or minute quota reached": it stops the
batch (`QuotaReached`) instead of retrying and burning more of the quota.

Billing stays off on the Google project ($0 rule): with no billing account a quota
error is the worst case, never a bill.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Callable

import httpx

from .. import http
from . import llm
from .llm import Answer

log = logging.getLogger(__name__)

API_ROOT = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "gemini-flash-lite-latest"   # Google's moving alias; GEMINI_MODEL overrides
TIMEOUT = httpx.Timeout(60.0, connect=10.0)
MAX_OUTPUT_TOKENS = 8192      # a batch of 5 answers is about 2,000-3,000 tokens
MAX_ANSWER_BYTES = 64 * 1024


class GeminiError(llm.ModelError):
    """A call failed for good. The message never contains the key or the answer text."""


class QuotaReached(GeminiError, llm.QuotaReached):
    """HTTP 429: stop for this run; the queue continues next run."""


class ModelMissing(GeminiError, llm.ModelMissing):
    """HTTP 404: the model name is wrong or withdrawn (seen: gemini-2.5-flash listed but 404)."""


def api_key() -> str:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        raise GeminiError("GEMINI_API_KEY is not set")
    return key


def model_name() -> str:
    return os.environ.get("GEMINI_MODEL", "").strip() or DEFAULT_MODEL


def request_body(system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
    return {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": MAX_OUTPUT_TOKENS,
            "responseMimeType": "application/json",
            "responseSchema": schema,
        },
    }


def answer_of(payload: Any, model: str) -> Answer:
    """Pull the text out of a generateContent response, or raise GeminiError."""
    if not isinstance(payload, dict):
        raise GeminiError("response is not a JSON object")
    feedback = payload.get("promptFeedback") or {}
    if feedback.get("blockReason"):
        raise GeminiError(f"prompt blocked: {feedback.get('blockReason')}")
    candidates = payload.get("candidates") or []
    if not candidates or not isinstance(candidates[0], dict):
        raise GeminiError("no candidate in response")
    cand = candidates[0]
    reason = cand.get("finishReason")
    if reason not in (None, "STOP"):
        raise GeminiError(f"answer not finished: {reason}")
    parts = (cand.get("content") or {}).get("parts") or []
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    if not text.strip():
        raise GeminiError("empty answer")
    usage = payload.get("usageMetadata") or {}
    return Answer(text=text, model=str(payload.get("modelVersion") or model),
                  input_tokens=usage.get("promptTokenCount"), output_tokens=usage.get("candidatesTokenCount"))


def generate(system: str, user: str, schema: dict[str, Any], *, client: httpx.Client | None = None,
             model: str | None = None, attempts: int = 3, sleep: Callable[[float], None] = time.sleep) -> Answer:
    """One generateContent call. Retries a 5xx or network error (Gemini answers 503 when busy:
    seen in the first sample, 2026-11-26); a 429 stops at once."""
    model = model or model_name()
    url = f"{API_ROOT}/models/{model}:generateContent"
    headers = {"x-goog-api-key": api_key(), "Content-Type": "application/json"}
    body = request_body(system, user, schema)
    own = client is None
    c = client or http.client(timeout=TIMEOUT)
    try:
        for attempt in range(1, attempts + 1):
            try:
                r = c.post(url, json=body, headers=headers)
            except httpx.HTTPError as exc:
                if attempt == attempts:
                    raise GeminiError(f"{type(exc).__name__} after {attempt} attempt(s)") from None
                sleep(http.backoff_delay(attempt, base=4.0))
                continue
            if r.status_code == 429:
                raise QuotaReached("HTTP 429: quota reached")
            if r.status_code == 404:
                raise ModelMissing(f"HTTP 404: model {model} is not available to this key")
            if r.status_code >= 500 and attempt < attempts:
                sleep(http.backoff_delay(attempt, base=4.0))
                continue
            if r.status_code >= 400:
                raise GeminiError(f"HTTP {r.status_code} from model {model}")
            if len(r.content) > MAX_ANSWER_BYTES:
                raise GeminiError(f"answer larger than {MAX_ANSWER_BYTES} bytes")
            try:
                payload = r.json()
            except ValueError:
                raise GeminiError("response is not JSON") from None
            return answer_of(payload, model)
    finally:
        if own:
            c.close()
    raise AssertionError("unreachable")  # pragma: no cover


def list_models(*, client: httpx.Client | None = None) -> list[str]:
    """Model names this key can call with generateContent (for the first live check)."""
    own = client is None
    c = client or http.client(timeout=TIMEOUT)
    try:
        r = c.get(f"{API_ROOT}/models", headers={"x-goog-api-key": api_key()}, params={"pageSize": 200})
        if r.status_code >= 400:
            raise GeminiError(f"HTTP {r.status_code} listing models")
        names = []
        for m in r.json().get("models", []):
            if "generateContent" in (m.get("supportedGenerationMethods") or []):
                names.append(str(m.get("name", "")).removeprefix("models/"))
        return sorted(names)
    finally:
        if own:
            c.close()
