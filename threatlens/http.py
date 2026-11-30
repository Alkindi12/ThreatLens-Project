"""Shared HTTP access for collectors: one client, one timeout, one retry policy.

Every collector fetches through `get()` so that rate limits (429), server
hiccups (5xx) and network errors are retried the same way everywhere:
exponential backoff with jitter, `Retry-After` honoured when a server sends
one, and a hard stop after `attempts` tries. A 4xx other than 429 is a real
error and is not retried.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import random
import re
import shutil
import socket
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable

import httpx

from . import __version__

log = logging.getLogger(__name__)

REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.)[A-Za-z0-9._-]{1,100}$")


def user_agent(env: Any = None) -> str:
    """`ThreatLens/<version> (+<contact>)`: sources ask for a way to reach whoever runs the copy.

    Contact = $THREATLENS_CONTACT_URL (https only), else this copy's GitHub repository
    ($GITHUB_REPOSITORY, set by GitHub Actions), else no contact part. Nothing owner-specific
    is built in, so a fork never sends someone else's address (self-hosting, Stage 5).
    """
    env = os.environ if env is None else env
    url = (env.get("THREATLENS_CONTACT_URL") or "").strip()
    if not (url.startswith("https://") and len(url) <= 200 and not any(c.isspace() or c in "()" for c in url)):
        repo = (env.get("GITHUB_REPOSITORY") or "").strip()
        url = f"https://github.com/{repo}" if REPO_RE.fullmatch(repo) else ""
    return f"ThreatLens/{__version__} (+{url})" if url else f"ThreatLens/{__version__}"


USER_AGENT = user_agent()
RETRY_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
# Size limits (issue #37): a source that sends far more than it ever has is broken or hostile.
# Set well above today's real sizes; a collector passes its own when it needs more.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024           # get(): read into memory
MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024     # download(): streamed to disk (CVE baseline zip ~633 MB)
MAX_GUNZIP_BYTES = 256 * 1024 * 1024            # gunzip(): EPSS CSV ~16 MB unpacked


class FetchError(RuntimeError):
    """A request failed for good: retries exhausted or a non-retryable status."""


class TooLarge(FetchError):
    """A response, download or unpacked file is bigger than its limit."""


def _read_capped(response: httpx.Response, max_bytes: int, url: str) -> bytes:
    declared = response.headers.get("Content-Length")
    if declared and declared.isdigit() and int(declared) > max_bytes:
        raise TooLarge(f"{url} announces {int(declared):,} bytes, limit {max_bytes:,}")
    body = bytearray()
    for chunk in response.iter_bytes(1 << 16):
        body += chunk
        if len(body) > max_bytes:
            raise TooLarge(f"{url} sent more than {max_bytes:,} bytes")
    return bytes(body)


def gunzip(data: bytes, max_bytes: int = MAX_GUNZIP_BYTES) -> bytes:
    """Decompress gzip data, refusing anything that unpacks past `max_bytes` (a gzip bomb)."""
    import zlib

    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or d.unconsumed_tail:
        raise TooLarge(f"gzip data unpacks to more than {max_bytes:,} bytes")
    out += d.flush()
    if len(out) > max_bytes:
        raise TooLarge(f"gzip data unpacks to more than {max_bytes:,} bytes")
    return out


def github_headers() -> dict[str, str]:
    """Headers for api.github.com: a token when the environment has one (1,000 req/h vs 60 anonymous)."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


class RedirectRefused(httpx.HTTPError):
    """A source redirected to this machine or a private network (pentest TL-2026-05)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


def _private_target(host: str, resolve: Callable[..., Any] = socket.getaddrinfo) -> str | None:
    """The private, loopback, link-local or reserved address `host` is or resolves to, else None.
    A name that does not resolve is left to the request itself to fail."""
    try:
        addrs = [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        if host.lower().rstrip(".") == "localhost":
            return "localhost"
        try:
            addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in resolve(host, None)]
        except OSError:
            return None
    bad = [a for a in addrs if not a.is_global or a.is_multicast]
    return str(bad[0]) if bad else None


def _refuse_private_redirect(response: httpx.Response) -> None:
    """Response hook: a redirect may go to another public host (GitHub release downloads do),
    never into this machine or a private network, e.g. a cloud metadata address."""
    if response.has_redirect_location:   # httpx sets next_request only when not following, so read Location
        target = response.request.url.join(response.headers["location"])
        bad = _private_target(target.host)
        if bad:
            raise RedirectRefused(f"{response.request.url.host} redirected to a private address ({bad}); refused")


def client(**kwargs: Any) -> httpx.Client:
    """A client with the project user agent, timeouts and redirect following
    (redirects into private networks refused)."""
    kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
    kwargs.setdefault("follow_redirects", True)
    headers = {"User-Agent": USER_AGENT, **kwargs.pop("headers", {})}
    hooks = kwargs.pop("event_hooks", {})
    hooks = {**hooks, "response": [*hooks.get("response", []), _refuse_private_redirect]}
    return httpx.Client(headers=headers, event_hooks=hooks, **kwargs)


def backoff_delay(attempt: int, *, base: float = 1.0, cap: float = 60.0, rng: Callable[[], float] = random.random) -> float:
    """Delay before retry number `attempt` (1-based): base * 2**(attempt-1) plus up to `base` of jitter."""
    return min(cap, base * 2 ** (attempt - 1) + rng() * base)


def retry_after_seconds(response: httpx.Response, *, now: datetime | None = None) -> float | None:
    """Parse a Retry-After header (seconds or HTTP date); None when absent or unreadable."""
    value = response.headers.get("Retry-After")
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return max(0.0, (when - now).total_seconds())


def get(
    url: str,
    *,
    client: httpx.Client | None = None,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    attempts: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    retry_on: frozenset[int] = RETRY_STATUS,
    sleep: Callable[[float], None] | None = None,
    rng: Callable[[], float] = random.random,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> httpx.Response:
    """GET `url`, retrying transient failures. Returns the successful response or raises FetchError.

    The body is read with a size limit (`max_bytes`); a bigger response raises TooLarge
    and is not retried.

    `retry_on` is the set of status codes treated as transient (a source that
    signals rate limiting with 403, like NVD, adds it here).

    `etag` / `last_modified` make the request conditional (If-None-Match /
    If-Modified-Since); a 304 Not Modified is then returned as a normal response
    with an empty body, and the caller checks `response.status_code == 304`.
    """
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    sleep = sleep or time.sleep  # resolved at call time so tests can patch time.sleep
    if etag or last_modified:
        headers = dict(headers or {})
        if etag:
            headers.setdefault("If-None-Match", etag)
        if last_modified:
            headers.setdefault("If-Modified-Since", last_modified)
    own_client = client is None
    http = client or globals()["client"]()
    try:
        for attempt in range(1, attempts + 1):
            delay: float
            try:
                request = http.build_request("GET", url, params=params, headers=headers)
                streamed = http.send(request, stream=True)
                try:
                    body = _read_capped(streamed, max_bytes, url) if streamed.status_code < 400 else b""
                finally:
                    streamed.close()
                # a plain response with the already-decoded body (so no Content-Encoding to decode twice)
                kept = [(k, v) for k, v in streamed.headers.multi_items()
                        if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
                response = httpx.Response(streamed.status_code, headers=kept, content=body, request=request)
            except httpx.HTTPError as exc:  # timeouts, connection errors, protocol errors
                reason = f"{type(exc).__name__}: {exc}"
                if attempt == attempts:
                    raise FetchError(f"{reason} after {attempt} attempt(s): {url}") from exc
                delay = backoff_delay(attempt, base=base_delay, cap=max_delay, rng=rng)
            else:
                if response.status_code < 400:
                    return response
                reason = f"HTTP {response.status_code}"
                if response.status_code not in retry_on:
                    raise FetchError(f"{reason}: {url}")
                if attempt == attempts:
                    raise FetchError(f"{reason} after {attempt} attempt(s): {url}")
                server_wait = retry_after_seconds(response)
                delay = min(max_delay, server_wait) if server_wait is not None else backoff_delay(
                    attempt, base=base_delay, cap=max_delay, rng=rng
                )
            log.warning("%s for %s; retry %d/%d in %.1fs", reason, url, attempt, attempts - 1, delay)
            sleep(delay)
    finally:
        if own_client:
            http.close()
    raise AssertionError("unreachable")  # pragma: no cover


def download(
    url: str,
    dest: str | os.PathLike[str],
    *,
    client: httpx.Client | None = None,
    attempts: int = 3,
    base_delay: float = 2.0,
    sleep: Callable[[float], None] | None = None,
    rng: Callable[[], float] = random.random,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> int:
    """Stream a (possibly huge) file to `dest`, retrying the whole download on failure. Returns the byte count.

    Stops with TooLarge (not retried) once more than `max_bytes` arrive; the partial file is removed."""
    sleep = sleep or time.sleep
    own_client = client is None
    http = client or globals()["client"](timeout=httpx.Timeout(60.0, connect=10.0))
    try:
        for attempt in range(1, attempts + 1):
            try:
                with http.stream("GET", url) as resp:
                    if resp.status_code >= 400:
                        reason = f"HTTP {resp.status_code}"
                        if resp.status_code not in RETRY_STATUS or attempt == attempts:
                            raise FetchError(f"{reason}: {url}")
                    else:
                        declared = resp.headers.get("Content-Length")
                        if declared and declared.isdigit() and int(declared) > max_bytes:
                            raise TooLarge(f"{url} announces {int(declared):,} bytes, limit {max_bytes:,}")
                        size = 0
                        try:
                            with open(dest, "wb") as fh:
                                for chunk in resp.iter_bytes(1 << 20):
                                    size += len(chunk)
                                    if size > max_bytes:
                                        raise TooLarge(f"{url} sent more than {max_bytes:,} bytes")
                                    fh.write(chunk)
                        except TooLarge:
                            os.remove(dest)
                            raise
                        return size
            except httpx.HTTPError as exc:
                reason = f"{type(exc).__name__}: {exc}"
                if attempt == attempts:
                    raise FetchError(f"{reason} after {attempt} attempt(s): {url}") from exc
            delay = backoff_delay(attempt, base=base_delay, cap=120.0, rng=rng)
            log.warning("%s for %s; retry %d/%d in %.1fs", reason, url, attempt, attempts - 1, delay)
            sleep(delay)
    finally:
        if own_client:
            http.close()
    raise AssertionError("unreachable")  # pragma: no cover
