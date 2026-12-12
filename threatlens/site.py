"""Local viewer for the feed page (issue #14).

    python -m threatlens.publish --dir site/data          # write the feed files from the database
    python -m threatlens.site serve --data site/data      # then open http://127.0.0.1:8000

Security (issue #37):
- listens on the loopback address only (127.0.0.1 or ::1): other machines cannot connect;
- answers only requests whose Host header is the loopback address, so a web page
  in the browser cannot reach it through a DNS-rebinding trick;
- GET and HEAD only; serves only the page's own files and the data folder, with
  a fixed list of file types; anything outside them is 404, including ../ tricks;
- sends a strict Content-Security-Policy and other protective headers.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

WEB_DIR = Path(__file__).parent / "web"
LOOPBACK_NAMES = {"127.0.0.1", "::1", "localhost"}
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".xml": "application/rss+xml; charset=utf-8",   # data/feed.xml, data/critical.xml (Stage 5)
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",   # bundled masthead font (newspaper theme)
}
# connect-src: the page itself, plus the reader's own AI model (Stage 4 step 4.4): Google's Gemini
# API with the reader's key, or Ollama on this computer's loopback address. Nothing else.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "connect-src 'self' https://generativelanguage.googleapis.com https://api.groq.com http://127.0.0.1:11434 http://localhost:11434; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-cache",
}


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _inside(base: Path, rel: str) -> Path | None:
    """The file `rel` under `base`, or None when it escapes `base`, is not a file, or has a type we do not serve."""
    if "\x00" in rel or "\\" in rel:
        return None
    base = base.resolve()
    target = (base / rel.lstrip("/")).resolve()
    if not target.is_relative_to(base) or not target.is_file() or target.suffix.lower() not in TYPES:
        return None
    return target


def make_handler(data_dir: Path, port: int) -> type[BaseHTTPRequestHandler]:
    allowed_hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]")}

    class Handler(BaseHTTPRequestHandler):
        server_version = "ThreatLens"
        sys_version = ""

        def _resolve(self) -> Path | None:
            path = unquote(urlsplit(self.path).path)
            if path in ("", "/"):
                path = "/index.html"
            if path.startswith("/data/"):
                return _inside(data_dir, path[len("/data/"):])
            return _inside(WEB_DIR, path)

        def _send(self, head_only: bool) -> None:
            if self.headers.get("Host", "") not in allowed_hosts:
                self._error(HTTPStatus.MISDIRECTED_REQUEST)
                return
            target = self._resolve()
            if target is None:
                self._error(HTTPStatus.NOT_FOUND)
                return
            body = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", TYPES[target.suffix.lower()])
            self.send_header("Content-Length", str(len(body)))
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _error(self, status: HTTPStatus) -> None:
            body = f"{status.value} {status.phrase}\n".encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 (http.server naming)
            self._send(head_only=False)

        def do_HEAD(self) -> None:  # noqa: N802
            self._send(head_only=True)

        def _not_allowed(self) -> None:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED)

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

        def log_message(self, format: str, *args: object) -> None:  # quiet: one line per request to stderr
            sys.stderr.write(f"{self.command} {urlsplit(self.path).path} -> {args[1] if len(args) > 1 else ''}\n")

    return Handler


def make_server(data_dir: Path, host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    if not is_loopback(host):
        raise ValueError(f"refusing to listen on {host!r}: the viewer only listens on this machine (127.0.0.1 or ::1)")
    server = ThreadingHTTPServer((host, port), make_handler(Path(data_dir), port))
    if port == 0:  # tests: an ephemeral port is known only after binding
        server.RequestHandlerClass = make_handler(Path(data_dir), server.server_address[1])
    return server


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.site", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="serve the page and the feed files on this machine only")
    serve.add_argument("--data", type=Path, default=Path("site/data"), help="feed files folder (default: site/data)")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--host", default="127.0.0.1", help="loopback address only (127.0.0.1 or ::1)")
    args = ap.parse_args(argv)
    if not (args.data / "index.json").exists():
        print(f"no feed files in {args.data}; run: python -m threatlens.publish --dir {args.data}", file=sys.stderr)
        return 2
    try:
        server = make_server(args.data, args.host, args.port)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"ThreatLens: http://{'localhost' if args.host != '::1' else '[::1]'}:{args.port}  (this machine only; Ctrl+C stops)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
