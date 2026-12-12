"""Local viewer and page code: loopback only, Host check, path confinement, headers, safe page code."""
import http.client
import json
import re
import threading
from pathlib import Path

import pytest

from threatlens.site import CSP, WEB_DIR, make_server


@pytest.fixture
def server(tmp_path):
    data = tmp_path / "data"
    (data / "months").mkdir(parents=True)
    (data / "index.json").write_text(json.dumps({"format": 1, "items": []}))
    (data / "months" / "2026-11.json").write_text(json.dumps({"format": 1, "items": []}))
    (data / "notes.txt").write_text("not a served type")
    (tmp_path / "secret.json").write_text('{"secret": true}')
    srv = make_server(data, "127.0.0.1", 0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def request(srv, path, method="GET", host=None):
    port = srv.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest(method, path, skip_host=True)
    conn.putheader("Host", host or f"127.0.0.1:{port}")
    conn.endheaders()
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp, body


def test_serves_page_and_data_with_security_headers(server):
    resp, body = request(server, "/")
    assert resp.status == 200 and b"<title>ThreatLens</title>" in body
    assert resp.getheader("Content-Security-Policy") == CSP and "frame-ancestors 'none'" in CSP
    assert resp.getheader("X-Content-Type-Options") == "nosniff" and resp.getheader("Referrer-Policy") == "no-referrer"
    resp, body = request(server, "/data/months/2026-11.json")
    assert resp.status == 200 and resp.getheader("Content-Type").startswith("application/json")


@pytest.mark.parametrize("path", [
    "/data/../secret.json", "/data/%2e%2e/secret.json", "/../pyproject.toml", "/%2e%2e/%2e%2e/etc/passwd",
    "/data/notes.txt", "/data/missing.json", "/data/..%5csecret.json", "/data/x%00.json",
])
def test_nothing_outside_the_two_folders(server, path):
    resp, body = request(server, path)
    assert resp.status == 404 and b"secret" not in body


def test_foreign_host_header_is_refused(server):
    resp, _ = request(server, "/", host="evil.example:80")
    assert resp.status == 421, "blocks DNS rebinding: a page on another site cannot read the viewer"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_read_only(server, method):
    resp, _ = request(server, "/", method=method)
    assert resp.status == 405


def test_head_has_no_body(server):
    resp, body = request(server, "/", method="HEAD")
    assert resp.status == 200 and body == b""


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.org"])
def test_only_loopback_addresses(tmp_path, host):
    with pytest.raises(ValueError, match="only listens on this machine"):
        make_server(tmp_path, host, 0)


# -- the page code itself ------------------------------------------------------

@pytest.mark.parametrize("script", ["app.js", "status.js", "prefs.js", "filters.js", "store.js", "detail.js", "assist.js"])
def test_page_code_never_parses_data_as_html_or_code(script):
    js = (WEB_DIR / script).read_text()
    for pattern in (r"\.innerHTML", r"\.outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\(",
                    r"new Function", r"setTimeout\(\s*['\"`]", r"\.setAttribute\(\s*['\"]on"):
        assert not re.search(pattern, js), f"unsafe pattern in {script}: {pattern}"
    if script in ("filters.js", "store.js", "detail.js", "assist.js"):
        assert "document" not in js, f"{script} is pure logic: it never touches the page"
    else:
        assert "textContent" in js
    if ".href" in js:
        assert 'rel = "noopener noreferrer"' in js, f"{script}: links open without access to this page"


@pytest.mark.parametrize("page", ["index.html", "status.html"])
def test_page_has_no_inline_code_or_outside_resources(page):
    html = (WEB_DIR / page).read_text()
    assert "Content-Security-Policy" in html and "unsafe-inline" not in html and "unsafe-eval" not in html
    assert not re.search(r"<script(?![^>]*\bsrc=)", html), "no inline scripts"
    assert not re.search(r"<style|\sstyle=|\son[a-z]+=", html), "no inline styles or event handlers"
    for f in WEB_DIR.iterdir():
        if f.suffix == ".woff2":   # binary font file (newspaper theme)
            continue
        text = f.read_text()
        assert not re.search(r"(src|href)=[\"']?(https?:)?//", text), f"outside resource in {f.name}"
        assert "@import" not in text and "url(http" not in text



def test_status_page_is_served_and_linked(server):
    for path, kind in (("/status.html", "text/html"), ("/status.js", "text/javascript"), ("/status.css", "text/css")):
        resp, body = request(server, path)
        assert resp.status == 200 and resp.getheader("Content-Type").startswith(kind), path
        assert resp.getheader("Content-Security-Policy") == CSP
    resp, body = request(server, "/status.html")
    assert b"<title>ThreatLens status</title>" in body and b'href="index.html"' in body
    assert 'href="status.html"' in (WEB_DIR / "index.html").read_text(), "the feed page links to the status page"


def test_display_settings_load_first_and_only_known_values():
    for page in ("index.html", "status.html"):
        html = (WEB_DIR / page).read_text()
        head = html[:html.index("</head>")]
        assert '<script src="prefs.js"></script>' in head, f"{page}: display settings apply before drawing"
    js = (WEB_DIR / "prefs.js").read_text()
    assert "choices.some(([v]) => v === saved[k])" in js, "stored values are checked against the known choices"
    assert "try {" in js and "localStorage" in js, "storage access is guarded"


def test_colour_tokens_meet_contrast():
    """Every text colour token reaches 4.5:1 on every background, in every theme (docs/display.md)."""
    css = (WEB_DIR / "style.css").read_text()

    def block(start):
        i = css.index(start)
        return css[i:css.index("}", i)]

    def tokens(text):
        return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-f]{6})", text))

    def lum(h):
        r, g, b = (int(h[i:i + 2], 16) / 255 for i in (1, 3, 5))
        f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4  # noqa: E731
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)

    def ratio(a, b):
        hi, lo = sorted((lum(a), lum(b)), reverse=True)
        return (hi + 0.05) / (lo + 0.05)

    light = tokens(block(":root {"))
    dark = {**light, **tokens(block(':root[data-theme="dark"]'))}
    comic = {**light, **tokens(block(':root[data-theme="comic"]'))}
    paper = {**light, **tokens(block(':root[data-theme="paper"]'))}
    for name, t in (("light", light), ("dark", dark), ("comic", comic), ("paper", paper)):
        for fg in ("text", "text-2", "text-3", "accent", "crit-text", "ok-text", "warn-text", "bad-text"):
            for bg in ("bg", "surface", "surface-2"):
                assert ratio(t[fg], t[bg]) >= 4.5, f"{name}: --{fg} on --{bg} is {ratio(t[fg], t[bg]):.2f}"
        for fill in ("accent-fill", "sev-critical", "sev-low", "sev-unrated"):
            assert ratio(t[fill], "#ffffff") >= 4.5, f"{name}: white text on --{fill}"
