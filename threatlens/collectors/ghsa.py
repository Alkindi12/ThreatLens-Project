"""GitHub Advisory Database collector, read through OSV — Stage 2 step 9.

Source:   https://osv-vulnerabilities.storage.googleapis.com (OSV's public bucket; no key, no
          rate limit published). Per ecosystem:
            {eco}/modified_id.csv  "modified,ID" lines, newest first (npm ~9 MB, others < 1.2 MB)
            {eco}/{ID}.json        one OSV record
            {eco}/all.zip          every record of the ecosystem (npm ~220 MB, others < 40 MB)
          Only GHSA-* records are used (GitHub-reviewed advisories). OSV's other ids in the same
          folders (MAL-* malicious packages, PYSEC-*, GO-*) are skipped: MAL is a different kind of
          data (~2,600 a month on npm) and PYSEC/GO mostly repeat a GHSA.
Licence:  GitHub Advisory Database, CC BY 4.0 (https://github.com/github/advisory-database):
          credit GitHub and link to the original; every item links to github.com/advisories.
Volume:   ~1,550 GHSA changes a month over the ecosystems below (measured 2026-11-25), so a normal
          hourly run downloads the newest few KB of each change list and a handful of records.

Two fetch modes per ecosystem:
  baseline  first run, or a gap longer than MAX_DELTA_GAP: all.zip, records modified since `since`.
  delta     normal run: read the change list from the top with HTTP Range requests until a line
            is older than `since`, then download just those records.

Design decisions (2026-11-25):
- A. MAL-* malicious-package reports are skipped for now.
- B. An advisory with no CVE id becomes its own feed item, advisory:GHSA-…, type vulnerability.
- C. An advisory with a CVE id only adds to that CVE's item when the CVE is stored: GitHub link,
  GHSA id, packages and fixed versions, GitHub's rating word. GitHub's CVSS score is used only
  when the CVE has no score yet. It never creates CVE items and never sets a title or summary.

A record bigger than MAX_RECORD_BYTES is skipped and counted (records_too_large /
records_missing), so one huge record cannot stop the source; a member that unpacks like a
zip bomb still fails the run.

Mass re-exports: OSV sometimes marks a whole folder modified at once (seen 2026-11-24 for
Ubuntu: all 8,438 notices). Then an ecosystem has more than MAX_DELTA_RECORDS changes and
that run reads its all.zip once (npm ~220 MB); the next run is back to the change list.

Known gaps: a withdrawn advisory is skipped but an item made from it earlier is not removed; a
CVE stored after its advisory was read is linked only when the advisory changes again; CVSS v4.0
vectors are not turned into a number (cvss.py), so a v4.0-only advisory keeps GitHub's word.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from .. import cvss, db, http
from ..model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id, severity_label_for
from . import register
from .base import Collector
from .cve_program import _read_member

log = logging.getLogger(__name__)

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
ADVISORY_PAGE = "https://github.com/advisories/{ghsa}"
TMP_ENV = "THREATLENS_TMP"
# OSV ecosystem folder names that GitHub reviews (github/advisory-database, Nov 2026).
ECOSYSTEMS = ("npm", "PyPI", "Maven", "Go", "Packagist", "crates.io", "NuGet", "RubyGems",
              "Pub", "Hex", "GitHub Actions", "SwiftURL")
MAX_DELTA_GAP = timedelta(days=14)
MAX_DELTA_RECORDS = 1000          # more changes than this in one ecosystem: read all.zip instead (~0.3 s a record)
RANGE_FIRST = 64 * 1024           # first Range read of a change list (~1,000 lines)
MAX_LIST_BYTES = 32 * 1024 * 1024  # whole change list, at most (npm ~9 MB)
MAX_RECORD_BYTES = 2 * 1024 * 1024
MAX_ZIP_BYTES = 1024 * 1024 * 1024
LOOKUP_CHUNK = 200
MAX_NOTED = 20
MAX_PACKAGES = 10
MAX_FIXED = 5
TITLE_MAX = 160
SUMMARY_MAX = 1000
_LABELS = {"critical": SeverityLabel.CRITICAL, "high": SeverityLabel.HIGH,
           "moderate": SeverityLabel.MEDIUM, "medium": SeverityLabel.MEDIUM, "low": SeverityLabel.LOW}
_CVE_IN_TEXT = re.compile(r"(?<![\w-])(CVE-\d{4}-\d{4,7})(?![\w-])", re.IGNORECASE)
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)  # never applied: later than any stored date


def parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().replace("Z", "+00:00")
    # OSV writes nanoseconds (2026-11-25T06:45:17.754561954Z); Python reads at most microseconds
    head, dot, rest = v.partition(".")
    if dot:
        digits = "".join(c for c in rest if c.isdigit())
        v = f"{head}.{digits[:6]}{rest[len(digits):]}"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _plain(text: Any) -> str:
    return " ".join(str(text or "").replace("\x00", "").split())


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def is_ghsa(ghsa_id: Any) -> bool:
    try:
        item_id(advisory=str(ghsa_id))
    except ValueError:
        return False
    return str(ghsa_id).upper().startswith("GHSA-")


def cves_of(rec: dict[str, Any]) -> list[str]:
    """CVE ids from `aliases`; when there are none, from the title.

    Seen live 2026-11-25: Microsoft's .NET advisories (e.g. GHSA-6856-87hx-p5x7, "Microsoft
    Security Advisory CVE-2026-105544 - .NET ...") reach OSV with no aliases at all."""
    out = []
    for a in rec.get("aliases") or []:
        a = str(a).strip().upper()
        try:
            item_id(cve=a)
        except ValueError:
            continue
        out.append(a)
    if not out:
        out = [m.upper() for m in _CVE_IN_TEXT.findall(str(rec.get("summary") or ""))[:5]]
    return list(dict.fromkeys(out))


def usable(rec: Any) -> bool:
    """A reviewed, not withdrawn GitHub advisory."""
    if not isinstance(rec, dict) or not is_ghsa(rec.get("id")) or rec.get("withdrawn"):
        return False
    return (rec.get("database_specific") or {}).get("github_reviewed") is not False


def packages(rec: dict[str, Any]) -> list[dict[str, Any]]:
    """[{"ecosystem", "name", "fixed": [versions]}] — at most MAX_PACKAGES, MAX_FIXED versions each."""
    out: dict[tuple[str, str], list[str]] = {}
    for a in rec.get("affected") or []:
        pkg = (a or {}).get("package") or {}
        eco, name = _plain(pkg.get("ecosystem"))[:40], _plain(pkg.get("name"))[:200]
        if not eco or not name:
            continue
        fixed = out.setdefault((eco, name), [])
        for r in a.get("ranges") or []:
            for ev in (r or {}).get("events") or []:
                v = _plain((ev or {}).get("fixed"))[:60]
                if v and v not in fixed and len(fixed) < MAX_FIXED:
                    fixed.append(v)
        if len(out) >= MAX_PACKAGES:
            break
    return [{"ecosystem": e, "name": n, "fixed": f} for (e, n), f in out.items()]


def severity(rec: dict[str, Any]) -> tuple[float | None, SeverityLabel, str | None]:
    """(CVSS v3 score or None, label, GitHub's rating word or None)."""
    word = str((rec.get("database_specific") or {}).get("severity") or "").strip().lower() or None
    scores = [cvss.base_score(s.get("score")) for s in rec.get("severity") or []
              if isinstance(s, dict) and s.get("type") == "CVSS_V3"]
    scores = [s for s in scores if s is not None]
    score = max(scores) if scores else None
    if score is not None and score > 0:
        return score, severity_label_for(score), word
    return None, _LABELS.get(word or "", SeverityLabel.UNRATED), word


def changed_ids(lines: Iterable[str], since: datetime) -> tuple[list[str], bool]:
    """GHSA ids from 'modified,ID' lines (newest first) modified at or after `since`.

    Returns (ids, reached_older): reached_older is True once a line older than `since` was seen,
    i.e. the window is complete."""
    ids: list[str] = []
    for line in lines:
        ts, sep, rid = line.strip().partition(",")
        if not sep:
            continue
        when = parse_ts(ts)
        if when is None:
            continue
        if when < since:
            return ids, True
        rid = rid.strip().rsplit("/", 1)[-1]
        if rid.startswith("GHSA-") and rid not in ids:
            ids.append(rid)
    return ids, False


def _url(eco: str, name: str) -> str:
    return f"{BUCKET}/{quote(eco)}/{quote(name)}"


@register
class GhsaCollector(Collector):
    name = "ghsa"
    interval_minutes = 60
    initial_lookback = timedelta(days=365)

    # -- fetch -----------------------------------------------------------------
    @staticmethod
    def clock() -> datetime:
        """The time used to pick baseline or delta (tests replace it)."""
        return datetime.now(timezone.utc)

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        now = self.clock()
        since = since or now - (self.lookback() or timedelta(days=365))
        if self.conn is None:
            raise RuntimeError("fetch() needs the database connection that run() sets")
        counts = {"advisories": 0, "skipped_other": 0, "cves_linked": 0, "cves_not_stored": 0,
                  "own_items": 0, "baseline": [], "per_ecosystem": {}}
        seen: set[str] = set()
        chunk: list[dict[str, Any]] = []
        for eco in ECOSYSTEMS:
            n = 0
            for rec in self._records(eco, since, now, counts):
                rid = str(rec.get("id", "")).upper()
                if not usable(rec):
                    counts["skipped_other"] += 1
                    continue
                if rid in seen:   # one advisory can sit in several ecosystem folders
                    continue
                seen.add(rid)
                n += 1
                chunk.append(rec)
                if len(chunk) >= LOOKUP_CHUNK:
                    yield from self._classify(chunk, counts)
                    chunk = []
            counts["per_ecosystem"][eco] = n
        yield from self._classify(chunk, counts)
        if not counts["baseline"]:
            del counts["baseline"]
        self.info.update(counts)

    def _records(self, eco: str, since: datetime, now: datetime, counts: dict[str, Any]) -> Iterable[dict[str, Any]]:
        if now - since > MAX_DELTA_GAP:
            counts["baseline"].append(eco)
            yield from self._zip_records(eco, since)
            return
        ids = self._changed(eco, since)
        if ids is None:
            counts["baseline"].append(eco)
            yield from self._zip_records(eco, since)
            return
        for rid in ids:
            try:
                yield http.get(_url(eco, f"{rid}.json"), client=self.http, max_bytes=MAX_RECORD_BYTES).json()
            except (http.FetchError, ValueError) as exc:   # includes TooLarge for one huge record
                self._note("records_missing", rid)
                log.warning("ghsa: %s/%s not read: %s", eco, rid, exc)

    def _note(self, key: str, rid: str) -> None:
        """Count a skipped record; keep the first MAX_NOTED ids for the run report."""
        self.info[f"{key}_count"] = self.info.get(f"{key}_count", 0) + 1
        ids = self.info.setdefault(key, [])
        if len(ids) < MAX_NOTED:
            ids.append(rid)

    def _changed(self, eco: str, since: datetime) -> list[str] | None:
        """Ids changed since `since`, reading the change list from the top; None = too many (use all.zip)."""
        size = RANGE_FIRST
        while True:
            resp = http.get(_url(eco, "modified_id.csv"), client=self.http,
                            headers={"Range": f"bytes=0-{size - 1}"}, max_bytes=MAX_LIST_BYTES)
            text = resp.content.decode("utf-8", errors="replace")
            whole = resp.status_code == 200 or len(resp.content) < size
            lines = text.splitlines() if whole else text.splitlines()[:-1]  # last line may be cut
            ids, complete = changed_ids(lines, since)
            if len(ids) > MAX_DELTA_RECORDS:
                return None
            if complete or whole:
                return ids
            if size >= MAX_LIST_BYTES:
                return None
            size = min(size * 4, MAX_LIST_BYTES)

    def _zip_records(self, eco: str, since: datetime) -> Iterable[dict[str, Any]]:
        with tempfile.TemporaryDirectory(dir=os.environ.get(TMP_ENV)) as tmp:
            path = Path(tmp) / "all.zip"   # fixed name: nothing from the archive becomes a path
            http.download(_url(eco, "all.zip"), path, client=self.http, max_bytes=MAX_ZIP_BYTES)
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    base = info.filename.rsplit("/", 1)[-1]
                    if not (base.startswith("GHSA-") and base.endswith(".json")):
                        continue
                    if info.file_size > MAX_RECORD_BYTES:   # one huge record must not stop the source
                        self._note("records_too_large", base.removesuffix(".json"))
                        continue
                    try:
                        rec = json.loads(_read_member(z, info, MAX_RECORD_BYTES))
                    except (ValueError, KeyError) as exc:
                        log.warning("ghsa: unreadable %s in %s/all.zip: %s", base, eco, exc)
                        continue
                    modified = parse_ts(rec.get("modified")) if isinstance(rec, dict) else None
                    if modified is not None and modified >= since:
                        yield rec

    def _classify(self, recs: list[dict[str, Any]], counts: dict[str, Any]) -> Iterable[dict[str, Any]]:
        if not recs:
            return
        known = db.lookup(self.conn, [f"cve:{c}" for r in recs for c in cves_of(r)], self.name)
        for rec in recs:
            counts["advisories"] += 1
            cves = cves_of(rec)
            if not cves:
                counts["own_items"] += 1
                yield {"kind": "advisory", "rec": rec}
                continue
            for cve in cves:
                stored = known.get(f"cve:{cve}")
                if stored is None:
                    counts["cves_not_stored"] += 1
                    continue
                counts["cves_linked"] += 1
                yield {"kind": "cve", "rec": rec, "cve": cve, "unrated": stored.unrated}

    # -- convert ---------------------------------------------------------------
    def convert(self, raw: dict[str, Any]) -> Item | None:
        rec = raw["rec"]
        ghsa = str(rec["id"]).strip()
        fetched_at = datetime.now(timezone.utc)
        score, label, word = severity(rec)
        pkgs = packages(rec)
        extra: dict[str, Any] = {"ghsa_packages": pkgs}
        if word:
            extra["ghsa_severity"] = word
        source = SourceRef(source=self.name, url=ADVISORY_PAGE.format(ghsa=quote(ghsa)), fetched_at=fetched_at)
        products = list(dict.fromkeys(p["name"] for p in pkgs))
        if raw["kind"] == "cve":
            use_score = raw["unrated"] and score is not None   # decision C: only fills an empty score
            return Item(
                id=item_id(cve=raw["cve"]), type=ItemType.VULNERABILITY, title="",
                identifiers=[raw["cve"], ghsa], published_at=_NOT_A_DATE,
                severity_score=score if use_score else None,
                severity_label=label if use_score else SeverityLabel.UNRATED,
                severity_origin=SeverityOrigin.VENDOR if use_score else None,
                products=products, sources=[source], extra=extra,
            )
        published = parse_ts(rec.get("published")) or parse_ts(rec.get("modified"))
        if published is None:
            return None
        cwes = [c for c in (rec.get("database_specific") or {}).get("cwe_ids") or [] if isinstance(c, str)]
        if cwes:
            extra["cwes"] = list(dict.fromkeys(cwes))[:10]
        first = pkgs[0] if pkgs else None
        title = _plain(rec.get("summary")) or (
            f"{first['ecosystem']} package {first['name']}: security advisory" if first else f"GitHub advisory {ghsa}")
        others = [str(a).strip() for a in rec.get("aliases") or [] if isinstance(a, str) and a.strip()]
        return Item(
            id=item_id(advisory=ghsa), type=ItemType.VULNERABILITY,
            title=_clip(title, TITLE_MAX), summary=_clip(_plain(rec.get("details")), SUMMARY_MAX),
            identifiers=[ghsa, *others[:5]], published_at=published,
            source_updated_at=parse_ts(rec.get("modified")),
            severity_score=score, severity_label=label,
            severity_origin=SeverityOrigin.VENDOR if label != SeverityLabel.UNRATED else None,
            products=products, sources=[source], extra=extra,
        )
