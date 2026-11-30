"""Do the source links in the published feed still work? (gate G1, issue #18)

    python -m threatlens.linkcheck --data site/data --per-source 10

Reads only the published files (months/*.json), never the database. Takes a sample of
item links for every source, asks each once (GET, body not read), at most one request a
second per host, and prints per source how many answered.

Safety: the links are data written by other people. A link whose host is, or resolves
to, this machine or a private, link-local or reserved network is refused, at every
redirect too, so a hostile feed entry cannot make this tool reach local services.
The request then goes to the very address that was checked (the hostname is sent as
Host and, for https, as the TLS name, so certificates are still verified against it):
a DNS answer that changes between the check and the request (DNS rebinding,
pentest TL-2026-01) cannot redirect it. Proxy settings from the environment are
ignored (TL-2026-02): a proxy would resolve the name again itself.
Only http(s) links exist in the files (enforced by the export).

Outcomes: ok (2xx/3xx at the end), blocked (401/403/429: the site refuses automated
readers; a person in a browser usually gets through), broken (404/410/5xx or no
answer), refused (private address).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import socket
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urljoin, urlsplit

import httpx

from . import http

MAX_REDIRECTS = 5
PER_HOST_DELAY = 1.0
BLOCKED = {401, 403, 429}


class Refused(Exception):
    pass


def _public(host: str, resolve: Callable[..., Any]) -> str:
    """The address to connect to; raise Refused unless every address of `host` is a public one."""
    if not host:
        raise Refused("no host")
    try:
        addrs = [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        try:
            infos = resolve(host, None)
        except OSError as e:
            raise Refused(f"cannot resolve {host}: {e}") from e
        addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos]
    for a in addrs:
        if not a.is_global or a.is_multicast:
            raise Refused(f"{host} is a private or local address ({a})")
    return str(addrs[0])


def check(url: str, client: httpx.Client, *, resolve: Callable[..., Any] = socket.getaddrinfo) -> tuple[str, str]:
    """(outcome, detail) for one link, following redirects by hand so each hop is checked."""
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return "refused", f"scheme {parts.scheme!r}"
        try:
            address = _public(parts.hostname or "", resolve)
        except Refused as e:
            return "refused", str(e)
        # connect to the checked address, never to a second DNS answer (TL-2026-01)
        original = httpx.URL(url)
        pinned = original.copy_with(host=address)
        headers = {"Host": original.netloc.decode("ascii")}
        extensions = {"sni_hostname": original.host} if original.scheme == "https" else {}
        try:
            with client.stream("GET", pinned, headers=headers, extensions=extensions) as resp:
                status = resp.status_code
                location = resp.headers.get("location")
        except httpx.HTTPError as e:
            return "broken", type(e).__name__
        if status in (301, 302, 303, 307, 308) and location:
            url = urljoin(url, location)
            continue
        if status < 400:
            return "ok", str(status)
        return ("blocked" if status in BLOCKED else "broken"), str(status)
    return "broken", "too many redirects"


def sample(data: Path, per_source: int, *, seed: int = 0) -> dict[str, list[str]]:
    """Up to `per_source` distinct links for every source, from all month files."""
    links: dict[str, set[str]] = defaultdict(set)
    for path in sorted((data / "months").glob("*.json")):
        doc = json.loads(path.read_bytes())
        for item in doc.get("items", []):
            for link in item.get("links", []):
                links[str(link.get("source", "?"))].add(str(link.get("url", "")))
    rng = random.Random(seed)  # nosec B311 # picks which links to check; not security
    return {src: rng.sample(sorted(urls), min(per_source, len(urls))) for src, urls in sorted(links.items())}


def run(picked: dict[str, list[str]], client: httpx.Client, *, resolve: Callable[..., Any] = socket.getaddrinfo,
        sleep: Callable[[float], None] = time.sleep, delay: float = PER_HOST_DELAY) -> dict[str, Any]:
    last: dict[str, float] = {}
    out: dict[str, Any] = {}
    for source, urls in picked.items():
        counts: dict[str, int] = defaultdict(int)
        failures: list[dict[str, str]] = []
        for url in urls:
            host = urlsplit(url).hostname or ""
            wait = last.get(host, -1e9) + delay - time.monotonic()
            if wait > 0:
                sleep(wait)
            outcome, detail = check(url, client, resolve=resolve)
            last[host] = time.monotonic()
            counts[outcome] += 1
            if outcome != "ok":
                failures.append({"url": url, "outcome": outcome, "detail": detail})
        out[source] = {"checked": len(urls), **{k: counts.get(k, 0) for k in ("ok", "blocked", "broken", "refused")},
                       "failures": failures}
    return out


def render(results: dict[str, Any]) -> str:
    lines = [f"{'source':<18} {'checked':>7} {'ok':>4} {'blocked':>7} {'broken':>6} {'refused':>7}"]
    tot = defaultdict(int)
    for src, r in results.items():
        lines.append(f"{src:<18} {r['checked']:>7} {r['ok']:>4} {r['blocked']:>7} {r['broken']:>6} {r['refused']:>7}")
        for k in ("checked", "ok", "blocked", "broken", "refused"):
            tot[k] += r[k]
    lines.append(f"{'all':<18} {tot['checked']:>7} {tot['ok']:>4} {tot['blocked']:>7} {tot['broken']:>6} {tot['refused']:>7}")
    for src, r in results.items():
        for f in r["failures"]:
            lines.append(f"  {src}: {f['outcome']} {f['detail']}  {f['url']}")
    return "\n".join(lines) + "\n"


def main(argv: Iterable[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.linkcheck", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=Path("site/data"))
    ap.add_argument("--per-source", type=int, default=10)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(list(argv) if argv is not None else None)
    if not (args.data / "months").is_dir():
        print(f"no month files in {args.data}; download the published files first", file=sys.stderr)
        return 2
    if not 1 <= args.per_source <= 100:
        print("--per-source must be 1-100", file=sys.stderr)
        return 2
    picked = sample(args.data, args.per_source, seed=args.seed)
    with http.client(follow_redirects=False, timeout=15.0, trust_env=False) as client:   # TL-2026-02
        results = run(picked, client)
    print(json.dumps(results, indent=2) if args.json else render(results), end="" if not args.json else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
