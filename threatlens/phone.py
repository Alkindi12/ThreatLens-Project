"""Phone edition: a small copy of the feed, served from your own Cloudflare account behind your
own password, so you can read ThreatLens on a phone without keeping a computer on.
Setup: docs/phone-site.md.

    python -m threatlens.phone build --data site/data --out build/phone   # the files, no network
    python -m threatlens.phone deploy --dir build/phone                   # upload to Cloudflare

Why a separate edition: the full feed is too big for a phone and for Cloudflare's free plan
(index.json ~26 MB and month files up to ~36 MB; Cloudflare refuses files over 25 MiB, and the page
downloads a whole month file to open one item). The phone edition keeps the items published in
the last --days days (default 14) plus every exploited flaw, and splits the full items into one
small file per day (older exploited items: one file per month). The page reads them unchanged:
each card's "month" names its file.

deploy needs CLOUDFLARE_API_TOKEN (permission: Workers Scripts Edit), CLOUDFLARE_ACCOUNT_ID and
PHONE_KV_ID (a KV namespace for the failed-login counters). The password is the Worker secret
SITE_PASSWORD, set once in the Cloudflare dashboard; deploy keeps it and never sees it. Only the
files that changed are uploaded (Cloudflare skips files it already has, by hash).

Exit code: 0 done, 1 failed (the message never contains the token), 2 usage error.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from . import http, redact

WEB_DIR = Path(__file__).parent / "web"
WORKER_JS = Path(__file__).resolve().parents[1] / "ops" / "phone-worker.js"
MARKER = ".threatlens-phone"           # written into the build folder; only such a folder is ever emptied
DEFAULT_DAYS = 14
MAX_FILE_BYTES = 25 * 1024 * 1024      # Cloudflare static assets, every plan
MAX_FILES = 20_000                     # free plan
WEB_TYPES = {".html", ".js", ".css", ".svg", ".woff2"}   # .woff2: newspaper theme masthead font
DATA_COPIES = ("status.json", "feed.xml", "feed.json", "critical.xml", "critical.json")
KEY_RE = re.compile(r"^\d{4}-\d{2}(-\d{2})?$")    # the page accepts exactly these file names
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")

API = "https://api.cloudflare.com/client/v4"
DEFAULT_NAME = "threatlens-phone"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
ACCOUNT_RE = re.compile(r"^[0-9a-f]{32}$")
COMPATIBILITY_DATE = "2026-11-01"
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8",
    ".xml": "application/rss+xml; charset=utf-8", ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}


class PhoneError(RuntimeError):
    """A build or deploy problem. The message is safe to print."""


# --- build ----------------------------------------------------------------------------------

def _when(text: str) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _dump(path: Path, doc: Any) -> None:
    raw = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()
    if len(raw) > MAX_FILE_BYTES:
        raise PhoneError(f"{path.name} would be {len(raw) / 2**20:.1f} MiB, over Cloudflare's 25 MiB: use fewer --days")
    path.write_bytes(raw)


def _prepare_out(out: Path) -> None:
    if out.exists():
        if not out.is_dir() or out.is_symlink():
            raise PhoneError(f"{out} is not a folder")
        if any(out.iterdir()) and not (out / MARKER).is_file():
            raise PhoneError(f"{out} is not empty and is not a phone build folder; refusing to empty it")
        shutil.rmtree(out)
    (out / "data" / "months").mkdir(parents=True)
    (out / MARKER).write_text("ThreatLens phone build: emptied and rewritten by python -m threatlens.phone build\n")


def build(data: Path, out: Path, *, days: int = DEFAULT_DAYS, now: datetime | None = None) -> dict[str, Any]:
    """Write the phone edition of the feed files in `data` into `out`. Returns counts."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    try:
        index = json.loads((data / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PhoneError(f"cannot read {data / 'index.json'}: {type(exc).__name__}") from None
    cards = [c for c in index.get("items") or [] if isinstance(c, dict)]

    wanted: dict[str, dict[str, str]] = {}          # source month file -> {item id: phone file key}
    kept: list[dict[str, Any]] = []
    for card in cards:
        month, published = str(card.get("month") or ""), _when(card.get("published") or "")
        if not MONTH_RE.match(month) or published is None:
            continue
        recent = published >= cutoff
        if not (recent or card.get("exploited")):
            continue
        key = published.strftime("%Y-%m-%d") if recent else month
        wanted.setdefault(month, {})[str(card.get("id"))] = key
        kept.append(card)

    _prepare_out(out)
    files: dict[str, list[dict[str, Any]]] = {}
    found: set[str] = set()
    for month in sorted(wanted):
        try:
            doc = json.loads((data / "months" / f"{month}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue                                  # its cards are dropped below
        ids = wanted[month]
        for item in doc.get("items") or []:
            key = ids.get(str(item.get("id"))) if isinstance(item, dict) else None
            if key is None:
                continue
            files.setdefault(key, []).append({**item, "month": key})
            found.add(str(item["id"]))

    phone_cards = [{**c, "month": wanted[c["month"]][str(c.get("id"))]} for c in kept if str(c.get("id")) in found]
    for key, items in files.items():
        if not KEY_RE.match(key):                     # pragma: no cover - keys come from the checks above
            raise PhoneError(f"bad file key {key!r}")
        _dump(out / "data" / "months" / f"{key}.json",
              {"format": 1, "month": key, "count": len(items), "items": sorted(items, key=lambda i: i["id"])})
    _dump(out / "data" / "index.json",
          {"format": 1, "generated": index.get("generated"), "window_days": days, "count": len(phone_cards),
           "edition": {"name": "phone", "days": days}, "items": phone_cards})
    for name in DATA_COPIES:
        if (data / name).is_file() and not (data / name).is_symlink():
            shutil.copyfile(data / name, out / "data" / name)
    for f in sorted(WEB_DIR.iterdir()):
        if f.is_file() and f.suffix in WEB_TYPES:
            shutil.copyfile(f, out / f.name)

    every = [p for p in out.rglob("*") if p.is_file() and p.name != MARKER]
    if len(every) > MAX_FILES:
        raise PhoneError(f"{len(every)} files, over Cloudflare's free-plan {MAX_FILES:,}: use fewer --days")
    big = [p for p in every if p.stat().st_size > MAX_FILE_BYTES]
    if big:
        raise PhoneError(f"{big[0].name} is over Cloudflare's 25 MiB limit")
    return {"cards": len(phone_cards), "of_cards": len(cards), "files": len(every),
            "day_files": sum(1 for k in files if len(k) == 10), "month_files": sum(1 for k in files if len(k) == 7),
            "mib": round(sum(p.stat().st_size for p in every) / 2**20, 1), "days": days,
            "missing": len(kept) - len(phone_cards)}


# --- deploy ---------------------------------------------------------------------------------

def asset_hash(content: bytes, path: str) -> str:
    """The 32-hex hash Cloudflare's manifest expects (as in Cloudflare's direct-upload example)."""
    ext = Path(path).suffix.lstrip(".")
    return hashlib.sha256((base64.b64encode(content).decode() + ext).encode()).hexdigest()[:32]


def manifest_of(folder: Path) -> dict[str, dict[str, Any]]:
    manifest = {}
    for p in sorted(folder.rglob("*")):
        if not p.is_file() or p.name == MARKER or p.is_symlink():
            continue
        rel = "/" + p.relative_to(folder).as_posix()
        if p.suffix not in CONTENT_TYPES:
            raise PhoneError(f"unexpected file type in the build: {rel}")
        content = p.read_bytes()
        manifest[rel] = {"hash": asset_hash(content, rel), "size": len(content)}
    if "/index.html" not in manifest or "/data/index.json" not in manifest:
        raise PhoneError(f"{folder} is not a phone build (no index.html or data/index.json)")
    return manifest


def _result(r: httpx.Response, what: str) -> Any:
    try:
        payload = r.json()
    except ValueError:
        payload = None
    if r.status_code >= 400 or not isinstance(payload, dict) or not payload.get("success", False):
        codes = []
        if isinstance(payload, dict):
            codes = [f"{e.get('code')}: {e.get('message')}" for e in payload.get("errors") or [] if isinstance(e, dict)]
        raise PhoneError(redact.redact(f"{what}: HTTP {r.status_code}" + (f" ({'; '.join(codes)[:300]})" if codes else "")))
    return payload.get("result")


def deploy(folder: Path, *, account: str, token: str, kv_id: str, name: str = DEFAULT_NAME,
           client: httpx.Client | None = None, worker_js: Path = WORKER_JS) -> dict[str, Any]:
    """Upload the build in `folder` as the Worker `name`, with the login Worker in front."""
    if not ACCOUNT_RE.match(account):
        raise PhoneError("CLOUDFLARE_ACCOUNT_ID must be the 32-character account id")
    if not re.fullmatch(r"[0-9a-f]{32}", kv_id):
        raise PhoneError("PHONE_KV_ID must be the 32-character KV namespace id")
    if not NAME_RE.match(name):
        raise PhoneError("the Worker name may use a-z, 0-9 and '-' only")
    if not token:
        raise PhoneError("CLOUDFLARE_API_TOKEN is not set")
    manifest = manifest_of(folder)
    by_hash = {v["hash"]: k for k, v in manifest.items()}
    script = worker_js.read_bytes()
    base = f"{API}/accounts/{account}/workers"
    auth = {"Authorization": f"Bearer {token}"}
    own = client is None
    c = client or http.client(timeout=httpx.Timeout(120.0, connect=15.0), follow_redirects=False)
    try:
        session = _result(c.post(f"{base}/scripts/{name}/assets-upload-session", headers=auth,
                                 json={"manifest": manifest}), "upload session") or {}
        jwt, buckets = session.get("jwt"), session.get("buckets") or []
        uploaded = 0
        for bucket in buckets:
            parts = {}
            for h in bucket:
                rel = by_hash.get(h)
                if rel is None:
                    raise PhoneError("Cloudflare asked for a file that is not in the manifest")
                content = (folder / rel.lstrip("/")).read_bytes()
                parts[h] = (h, base64.b64encode(content), CONTENT_TYPES[Path(rel).suffix])
            r = c.post(f"{base}/assets/upload", params={"base64": "true"},
                       headers={"Authorization": f"Bearer {jwt}"}, files=parts)
            done = _result(r, "file upload") or {}
            uploaded += len(bucket)
            if done.get("jwt"):
                jwt = done["jwt"]                     # the completion token, on the last bucket
        if not jwt:
            raise PhoneError("Cloudflare gave no completion token")
        metadata = {
            "main_module": "worker.js",
            "compatibility_date": COMPATIBILITY_DATE,
            "assets": {"jwt": jwt, "config": {"run_worker_first": True, "html_handling": "auto-trailing-slash",
                                              "not_found_handling": "none"}},
            "bindings": [{"type": "assets", "name": "ASSETS"},
                         {"type": "kv_namespace", "name": "STATE", "namespace_id": kv_id}],
            "keep_bindings": ["secret_text"],         # SITE_PASSWORD, set in the dashboard, stays
        }
        _result(c.put(f"{base}/scripts/{name}", headers=auth, files={
            "metadata": (None, json.dumps(metadata), "application/json"),
            "worker.js": ("worker.js", script, "application/javascript+module"),
        }), "Worker upload")
        _result(c.post(f"{base}/scripts/{name}/subdomain", headers=auth,
                       json={"enabled": True, "previews_enabled": False}), "workers.dev address")
    except httpx.HTTPError as exc:
        raise PhoneError(f"network error talking to Cloudflare: {type(exc).__name__}") from None
    finally:
        if own:
            c.close()
    return {"files": len(manifest), "uploaded": uploaded, "worker": name}


# --- command line ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.phone", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write the phone edition (no network)")
    b.add_argument("--data", type=Path, default=Path("site/data"), help="full feed files (default site/data)")
    b.add_argument("--out", type=Path, default=Path("build/phone"), help="build folder (default build/phone)")
    b.add_argument("--days", type=int, default=DEFAULT_DAYS, help=f"days of new items (default {DEFAULT_DAYS})")
    d = sub.add_parser("deploy", help="upload a build to your Cloudflare account")
    d.add_argument("--dir", type=Path, default=Path("build/phone"))
    d.add_argument("--name", default=os.environ.get("PHONE_WORKER_NAME", "").strip() or DEFAULT_NAME,
                   help=f"Worker name (default {DEFAULT_NAME}; also PHONE_WORKER_NAME)")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            if not 1 <= args.days <= 90:
                ap.error("--days must be 1-90")
            r = build(args.data, args.out, days=args.days)
            print(f"phone: {r['cards']:,} of {r['of_cards']:,} items (last {r['days']} days + exploited), "
                  f"{r['day_files']} day files, {r['month_files']} month files, {r['files']} files, {r['mib']} MiB"
                  + (f"; {r['missing']} card(s) without a full item left out" if r["missing"] else ""))
        else:
            r = deploy(args.dir, account=os.environ.get("CLOUDFLARE_ACCOUNT_ID", "").strip(),
                       token=os.environ.get("CLOUDFLARE_API_TOKEN", "").strip(),
                       kv_id=os.environ.get("PHONE_KV_ID", "").strip(), name=args.name)
            print(f"phone: deployed Worker {r['worker']}: {r['files']} files, {r['uploaded']} uploaded (the rest unchanged)")
    except PhoneError as exc:
        print(f"phone: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
