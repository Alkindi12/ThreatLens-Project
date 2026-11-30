"""Link check for gate G1 (#18): outcomes, private-address refusal at every hop, sampling, pacing."""
import json

import httpx
import pytest

from threatlens import linkcheck
from threatlens.linkcheck import check, render, run, sample

PUBLIC = {"example.org": "93.184.215.14", "cve.org": "104.18.1.1", "evil.example": "10.0.0.5"}


def resolve(host, port):
    if host not in PUBLIC:
        raise OSError("unknown host")
    return [(2, 1, 6, "", (PUBLIC[host], 0))]


def client(routes, seen=None):
    """Routes by the URL the user meant: requests go to the checked IP, the name travels as Host."""
    def handler(request):
        if seen is not None:
            seen.append(request)
        meant = f"{request.url.scheme}://{request.headers['host']}{request.url.raw_path.decode()}"
        status, headers = routes.get(meant, (404, {}))
        return httpx.Response(status, headers=headers)
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_request_goes_to_the_checked_address_not_a_second_dns_answer():
    """TL-2026-01: a resolver that answers public for the check, then 127.0.0.1 (DNS rebinding)."""
    answers = iter(["93.184.215.14", "127.0.0.1", "127.0.0.1"])
    rebinding = lambda host, port: [(2, 1, 6, "", (next(answers), 0))]  # noqa: E731
    seen = []
    c = client({"https://rebind.example:8443/admin": (200, {})}, seen)
    assert check("https://rebind.example:8443/admin", c, resolve=rebinding) == ("ok", "200")
    req = seen[0]
    assert req.url.host == "93.184.215.14" and req.url.port == 8443, "connected to the address that was checked"
    assert req.headers["host"] == "rebind.example:8443"
    assert req.extensions["sni_hostname"] == "rebind.example", "TLS name and certificate check use the hostname"


def test_ipv6_address_is_pinned_with_brackets():
    six = lambda host, port: [(10, 1, 6, "", ("2606:4700::6810:1", 0, 0, 0))]  # noqa: E731
    seen = []
    c = client({"http://v6.example/x": (200, {})}, seen)
    assert check("http://v6.example/x", c, resolve=six) == ("ok", "200")
    assert seen[0].url.host == "2606:4700::6810:1" and "sni_hostname" not in seen[0].extensions


def test_cli_ignores_proxy_settings(tmp_path, monkeypatch):
    """TL-2026-02: HTTP_PROXY would make a proxy resolve the name again, voiding the check."""
    made = {}
    real = linkcheck.http.client
    def spy(**kwargs):
        made.update(kwargs)
        return real(**kwargs)
    monkeypatch.setattr(linkcheck.http, "client", spy)
    monkeypatch.setattr(linkcheck, "run", lambda picked, client: {})
    data = months(tmp_path, [{"links": [{"source": "nvd", "url": "https://example.org/1"}]}])
    assert linkcheck.main(["--data", str(data)]) == 0
    assert made["trust_env"] is False


def test_outcomes():
    c = client({"https://example.org/ok": (200, {}), "https://example.org/gone": (404, {}),
                "https://example.org/bot": (403, {}), "https://example.org/err": (503, {}),
                "https://example.org/old": (301, {"location": "/ok"})})
    assert check("https://example.org/ok", c, resolve=resolve) == ("ok", "200")
    assert check("https://example.org/old", c, resolve=resolve) == ("ok", "200"), "relative redirect followed"
    assert check("https://example.org/gone", c, resolve=resolve) == ("broken", "404")
    assert check("https://example.org/bot", c, resolve=resolve) == ("blocked", "403")
    assert check("https://example.org/err", c, resolve=resolve) == ("broken", "503")
    assert check("https://unknown.example/x", c, resolve=resolve)[0] == "refused"


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:5433/", "http://localhost/", "http://[::1]/", "http://10.1.2.3/", "http://192.168.0.1/",
    "http://169.254.169.254/latest/meta-data/", "https://evil.example/", "ftp://example.org/", "file:///etc/passwd",
])
def test_private_and_odd_addresses_are_never_requested(url):
    asked = []

    def handler(request):
        asked.append(str(request.url))
        return httpx.Response(200)
    c = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    assert check(url, c, resolve=resolve)[0] == "refused"
    assert asked == []


def test_redirect_into_a_private_network_is_refused():
    c = client({"https://example.org/r": (302, {"location": "http://127.0.0.1:8000/admin"})})
    outcome, detail = check("https://example.org/r", c, resolve=resolve)
    assert outcome == "refused" and "127.0.0.1" in detail


def test_redirect_loop_stops():
    c = client({"https://example.org/a": (302, {"location": "/b"}), "https://example.org/b": (302, {"location": "/a"})})
    assert check("https://example.org/a", c, resolve=resolve) == ("broken", "too many redirects")


def test_network_error_is_broken():
    def boom(request):
        raise httpx.ConnectTimeout("slow")
    c = httpx.Client(transport=httpx.MockTransport(boom))
    assert check("https://example.org/x", c, resolve=resolve) == ("broken", "ConnectTimeout")


def months(tmp_path, items):
    (tmp_path / "months").mkdir()
    (tmp_path / "months" / "2026-11.json").write_text(json.dumps({"format": 1, "items": items}))
    return tmp_path


def test_sample_per_source_is_distinct_and_repeatable(tmp_path):
    items = [{"links": [{"source": "nvd", "url": f"https://example.org/{n}"},
                        {"source": "cve_program", "url": "https://cve.org/same"}]} for n in range(30)]
    data = months(tmp_path, items)
    a = sample(data, 5, seed=1)
    assert set(a) == {"nvd", "cve_program"} and len(a["nvd"]) == 5 and a["cve_program"] == ["https://cve.org/same"]
    assert sample(data, 5, seed=1) == a


def test_run_paces_each_host_and_renders(tmp_path):
    c = client({"https://example.org/1": (200, {}), "https://example.org/2": (404, {})})
    slept = []
    out = run({"nvd": ["https://example.org/1", "https://example.org/2"]}, c, resolve=resolve,
              sleep=slept.append, delay=60)
    assert out["nvd"]["ok"] == 1 and out["nvd"]["broken"] == 1 and len(out["nvd"]["failures"]) == 1
    assert len(slept) == 1 and slept[0] > 50, "the second request to the same host waits"
    text = render(out)
    assert "nvd" in text and "broken 404" in text


def test_cli(tmp_path, monkeypatch, capsys):
    assert linkcheck.main(["--data", str(tmp_path)]) == 2
    data = months(tmp_path, [{"links": [{"source": "nvd", "url": "https://example.org/1"}]}])
    assert linkcheck.main(["--data", str(data), "--per-source", "0"]) == 2
    monkeypatch.setattr(linkcheck, "run", lambda picked, client: {"nvd": {"checked": 1, "ok": 1, "blocked": 0,
                                                                         "broken": 0, "refused": 0, "failures": []}})
    assert linkcheck.main(["--data", str(data), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["nvd"]["ok"] == 1
