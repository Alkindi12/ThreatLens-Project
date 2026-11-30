"""The shared HTTP helper: retries, backoff, Retry-After, non-retryable errors."""
import httpx
import pytest

from threatlens import http

URL = "https://example.test/feed"


class Script:
    """A mock transport that replays a list of responses (or exceptions) in order."""

    def __init__(self, *steps):
        self.steps = list(steps)
        self.calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        status, headers = step if isinstance(step, tuple) else (step, {})
        return httpx.Response(status, headers=headers, text=f"status {status}")


def fetch(script, **kw):
    slept: list[float] = []
    with httpx.Client(transport=httpx.MockTransport(script)) as c:
        kw.setdefault("rng", lambda: 0.0)
        r = http.get(URL, client=c, sleep=slept.append, **kw)
    return r, slept


def test_success_first_try_does_not_sleep():
    s = Script(200)
    r, slept = fetch(s)
    assert r.status_code == 200 and s.calls == 1 and slept == []


def test_5xx_is_retried_with_growing_backoff():
    s = Script(503, 500, 200)
    r, slept = fetch(s)
    assert r.status_code == 200 and s.calls == 3
    assert slept == [1.0, 2.0], "base * 2**(attempt-1) with zero jitter"


def test_retry_after_seconds_is_honoured():
    s = Script((429, {"Retry-After": "7"}), 200)
    _, slept = fetch(s)
    assert slept == [7.0]


def test_retry_after_is_capped_by_max_delay():
    s = Script((429, {"Retry-After": "600"}), 200)
    _, slept = fetch(s, max_delay=45)
    assert slept == [45.0]


def test_retry_after_http_date_is_parsed():
    from datetime import datetime, timedelta, timezone
    when = datetime.now(timezone.utc) + timedelta(seconds=30)
    resp = httpx.Response(429, headers={"Retry-After": when.strftime("%a, %d %b %Y %H:%M:%S GMT")})
    secs = http.retry_after_seconds(resp)
    assert 25 <= secs <= 31
    assert http.retry_after_seconds(httpx.Response(429, headers={"Retry-After": "soon"})) is None
    assert http.retry_after_seconds(httpx.Response(429)) is None


def test_4xx_other_than_429_fails_immediately():
    s = Script(404, 200)
    with pytest.raises(http.FetchError, match="HTTP 404"):
        fetch(s)
    assert s.calls == 1


def test_retries_exhausted_raises_fetch_error():
    s = Script(500, 500, 500, 200)
    with pytest.raises(http.FetchError, match="HTTP 500 after 3 attempt"):
        fetch(s)
    assert s.calls == 3


def test_network_error_is_retried_then_raised():
    s = Script(httpx.ConnectError("refused"), 200)
    r, slept = fetch(s)
    assert r.status_code == 200 and s.calls == 2 and slept == [1.0]

    s = Script(httpx.ReadTimeout("slow"), httpx.ReadTimeout("slow"))
    with pytest.raises(http.FetchError, match="ReadTimeout"):
        fetch(s, attempts=2)
    assert s.calls == 2


def test_backoff_delay_has_jitter_and_cap():
    assert http.backoff_delay(1, rng=lambda: 0.5) == 1.5
    assert http.backoff_delay(3, rng=lambda: 0.0) == 4.0
    assert http.backoff_delay(10, cap=60, rng=lambda: 1.0) == 60.0


def test_client_sets_user_agent():
    with http.client() as c:
        assert c.headers["User-Agent"].startswith("ThreatLens/")
        assert c.follow_redirects is True


def test_conditional_headers_and_304():
    seen = {}
    def handler(request):
        seen.update(request.headers)
        return httpx.Response(304 if request.headers.get("If-None-Match") == '"abc"' else 200)
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        assert http.get(URL, client=c).status_code == 200
        assert "if-none-match" not in seen
        r = http.get(URL, client=c, etag='"abc"', last_modified="Fri, 13 Nov 2026 20:24:18 GMT")
    assert r.status_code == 304
    assert seen["if-none-match"] == '"abc"' and seen["if-modified-since"] == "Fri, 13 Nov 2026 20:24:18 GMT"


def test_download_streams_and_retries(tmp_path, monkeypatch):
    calls = []
    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(503)
        return httpx.Response(200, content=b"x" * (3 * 1024 * 1024 + 7))
    dest = tmp_path / "big.bin"
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        n = http.download(URL, dest, client=c, sleep=lambda s: None)
    assert n == 3 * 1024 * 1024 + 7 and dest.stat().st_size == n and len(calls) == 2


def test_download_gives_up_on_404(tmp_path):
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as c:
        with pytest.raises(http.FetchError, match="HTTP 404"):
            http.download(URL, tmp_path / "x", client=c, sleep=lambda s: None)


def test_github_headers(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False); monkeypatch.delenv("GH_TOKEN", raising=False)
    assert "Authorization" not in http.github_headers()
    monkeypatch.setenv("GITHUB_TOKEN", "t0k")
    assert http.github_headers()["Authorization"] == "Bearer t0k"


def test_retry_on_override_makes_403_transient():
    s = Script(403, 200)
    with pytest.raises(http.FetchError, match="HTTP 403"):
        fetch(s)
    s = Script(403, 200)
    r, slept = fetch(s, retry_on=http.RETRY_STATUS | {403})
    assert r.status_code == 200 and s.calls == 2


@pytest.mark.parametrize("target", ["http://127.0.0.1:5433/", "http://169.254.169.254/latest/meta-data/",
                                    "http://[::1]/", "http://10.0.0.5/", "http://localhost/admin"])
def test_redirect_into_a_private_network_is_refused(target):
    """Pentest TL-2026-05: a (compromised) source redirecting the collector to this machine or a metadata address."""
    def handler(request):
        if request.url.host == "source.example":
            return httpx.Response(302, headers={"Location": target})
        return httpx.Response(200, text="INTERNAL")
    with http.client(transport=httpx.MockTransport(handler)) as c:
        with pytest.raises(http.RedirectRefused):
            c.get("https://source.example/feed")


def test_redirect_to_another_public_host_still_works():
    def handler(request):
        if request.url.host == "source.example":
            return httpx.Response(302, headers={"Location": "https://93.184.215.14/file"})
        return httpx.Response(200, text="ok")
    with http.client(transport=httpx.MockTransport(handler)) as c:
        assert c.get("https://source.example/feed").text == "ok"


# --- Self-hosting (Stage 5): no owner-specific contact built in -----------------------------

@pytest.mark.parametrize("env, contact", [
    ({}, None),
    ({"GITHUB_REPOSITORY": "someone/threatlens"}, "https://github.com/someone/threatlens"),
    ({"GITHUB_REPOSITORY": "bad repo/x"}, None),
    ({"THREATLENS_CONTACT_URL": "https://example.org/contact", "GITHUB_REPOSITORY": "a/b"}, "https://example.org/contact"),
    ({"THREATLENS_CONTACT_URL": "http://example.org", "GITHUB_REPOSITORY": "a/b"}, "https://github.com/a/b"),
    ({"THREATLENS_CONTACT_URL": "https://x.org/a b)"}, None),
])
def test_user_agent_contact(env, contact):
    ua = http.user_agent(env)
    assert ua.startswith(f"ThreatLens/{http.__version__}")
    assert ua.endswith(f"(+{contact})") if contact else "(" not in ua
