"""CVE Program collector (cvelistV5) — issue #6. The primary record for every CVE.

Source:   https://github.com/CVEProject/cvelistV5 — CVE JSON 5.1 records.
Licence:  CVE content is free for any use under the CVE Terms of Use
          (https://www.cve.org/Legal/TermsOfUse); attribution kept via the
          cve.org link on every item.
Releases: one GitHub release about every hour, tagged cve_YYYY-MM-DD_HHMMZ, with
          two assets: `*_all_CVEs_at_midnight.zip.zip` (the whole list, ~660 MB,
          a zip inside a zip) and `*_delta_CVEs_at_HHMMZ.zip` (flat
          deltaCves/CVE-*.json, CUMULATIVE since midnight UTC, 0–5 MB).
Limits:   listing releases is one api.github.com call per run (60/h anonymous,
          1,000/h with GITHUB_TOKEN); asset downloads are not rate limited.

Two fetch modes:
  baseline  — first run, or any gap longer than `max_delta_gap`: download the
              latest full list and keep records published inside the look-back
              window (12 months by default, THREATLENS_INITIAL_LOOKBACK_DAYS).
  delta     — normal run: list releases since the watermark, take the newest
              delta zip of each UTC day touched, upsert every record in them.
              No date filter: the zips are cumulative and the upsert is
              idempotent, so the overlap is free and nothing can fall between
              two releases.

Mapping: title from the CNA (or the start of the description), English
description as summary, vendor/product from `affected`, the CNA's CVSS as the
vendor severity (v4.0 preferred, then v3.1, then v3.0), CWE ids, assigner and
reference links in `extra`. Records in state REJECTED are skipped. The CISA ADP container is ignored in Stage 1.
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

from .. import http
from .. import db
from ..model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id, severity_label_for
from . import register
from .base import Collector

log = logging.getLogger(__name__)

RELEASES_URL = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
RECORD_URL = "https://www.cve.org/CVERecord?id={cve}"
TMP_ENV = "THREATLENS_TMP"        # where the big baseline file is staged (default: system temp)
_TAG_RE = re.compile(r"^cve_(\d{4}-\d{2}-\d{2})_(\d{4})Z$")
_CVSS_ORDER = ("cvssV4_0", "cvssV3_1", "cvssV3_0")
_PLACEHOLDERS = {"", "n/a", "na", "none", "unknown", "unspecified", "-"}
MAX_REFERENCES = 10
# Zip limits (issue #37). Real values in Nov 2026: inner zip ~0.6 GB, records a few KB (largest well under 1 MB).
MAX_INNER_ZIP_BYTES = 4 * 1024 * 1024 * 1024
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_RATIO = 200          # unpacked/packed size of one member; text JSON packs ~10x, a zip bomb ~1000x


def _check_member(info: zipfile.ZipInfo, limit: int) -> None:
    """Refuse a zip member that is too big or packed suspiciously well (a zip bomb)."""
    if info.file_size > limit:
        raise http.TooLarge(f"zip member {info.filename} is {info.file_size:,} bytes, limit {limit:,}")
    if info.compress_size and info.file_size / info.compress_size > MAX_RATIO and info.file_size > (1 << 20):
        raise http.TooLarge(f"zip member {info.filename} unpacks {info.file_size // info.compress_size}x; looks like a zip bomb")


def _read_member(z: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Read one member, stopping at `limit` even if its header lies about the size."""
    _check_member(info, limit)
    with z.open(info) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise http.TooLarge(f"zip member {info.filename} is larger than {limit:,} bytes")
    return data
TITLE_MAX = 120


def parse_ts(value: str | None) -> datetime | None:
    """CVE timestamps: '2026-11-17T06:52:01.165Z', sometimes without Z or fraction; naive = UTC."""
    if not value:
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _clean(s: Any) -> str:
    return " ".join(str(s or "").split())


def _title_from_description(desc: str, cve: str) -> str:
    desc = _clean(desc)
    if not desc:
        return cve
    if len(desc) <= TITLE_MAX:
        return desc.rstrip(".")
    cut = desc[:TITLE_MAX].rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:.") + " …"


def _english_description(cna: dict[str, Any]) -> str:
    descs = cna.get("descriptions") or []
    for d in descs:
        if str(d.get("lang", "")).lower().startswith("en") and d.get("value"):
            return _clean(d["value"])
    return _clean(descs[0]["value"]) if descs and descs[0].get("value") else ""


def _cna_cvss(cna: dict[str, Any]) -> tuple[float | None, str | None, str | None, str | None]:
    """(score, label, version, vector) from the CNA metrics, best version first."""
    metrics = cna.get("metrics") or []
    for key in _CVSS_ORDER:
        for m in metrics:
            block = m.get(key) if isinstance(m, dict) else None
            if isinstance(block, dict) and isinstance(block.get("baseScore"), (int, float)):
                score = float(block["baseScore"])
                sev = str(block.get("baseSeverity", "")).lower()
                label = sev if sev in {s.value for s in SeverityLabel} else None
                return score, label, key.replace("cvss", "").replace("_", "."), block.get("vectorString")
    return None, None, None, None


@register
class CveProgramCollector(Collector):
    name = "cve_program"
    interval_minutes = 30
    initial_lookback = timedelta(days=365)
    max_delta_gap = timedelta(days=7)   # a longer gap falls back to the baseline list
    max_release_pages = 10              # 100 releases per page ≈ 4 days each

    # -- fetch ----------------------------------------------------------------
    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        self._stored_rejected = db.stored_rejected(self.conn) if self.conn is not None else set()
        now = datetime.now(timezone.utc)
        window_start = now - (self.lookback() or timedelta(days=365))
        if since is None or self.state.get("last_success_at") is None or (now - since) > self.max_delta_gap:
            log.info("%s: baseline mode, keeping records published since %s", self.name, window_start.date())
            yield from self._fetch_baseline(window_start)
        else:
            yield from self._fetch_deltas(since)

    def _releases(self, since: datetime | None, *, max_pages: int | None = None) -> list[dict[str, Any]]:
        """Releases published after `since` (as many pages as needed), newest first."""
        out: list[dict[str, Any]] = []
        for page in range(1, (max_pages or self.max_release_pages) + 1):
            resp = http.get(RELEASES_URL, client=self.http, headers=http.github_headers(),
                            params={"per_page": 100, "page": page})
            releases = resp.json()
            if not isinstance(releases, list):
                raise ValueError("unexpected releases response from GitHub")
            if not releases:
                break
            for r in releases:
                published = parse_ts(r.get("published_at"))
                if since is not None and published is not None and published < since:
                    return out
                out.append(r)
        return out

    @staticmethod
    def _asset(release: dict[str, Any], marker: str) -> dict[str, Any] | None:
        for a in release.get("assets") or []:
            if marker in str(a.get("name", "")):
                return a
        return None

    def _fetch_deltas(self, since: datetime) -> Iterable[dict[str, Any]]:
        releases = self._releases(since)
        newest_per_day: dict[str, dict[str, Any]] = {}
        for r in releases:  # newest first, so the first one seen per day wins
            m = _TAG_RE.match(str(r.get("tag_name", "")))
            if not m:
                continue
            day = m.group(1)
            if day not in newest_per_day and self._asset(r, "_delta_CVEs_at_"):
                newest_per_day[day] = r
        if not newest_per_day:
            log.info("%s: no new release since %s", self.name, since.isoformat())
            return
        seen: set[str] = set()
        for day in sorted(newest_per_day):  # oldest day first, so a later day's record wins the dedupe
            asset = self._asset(newest_per_day[day], "_delta_CVEs_at_")
            log.info("%s: delta %s (%d KB)", self.name, asset["name"], int(asset.get("size", 0)) // 1024)
            with tempfile.TemporaryDirectory(dir=os.environ.get(TMP_ENV)) as tmp:
                path = Path(tmp) / "delta.zip"
                http.download(asset["browser_download_url"], path, client=self.http)
                yield from self._records_in_zip(path, seen=seen, newer_wins=True)

    def _fetch_baseline(self, window_start: datetime) -> Iterable[dict[str, Any]]:
        for r in self._releases(None, max_pages=1)[:5]:
            asset = self._asset(r, "_all_CVEs_at_midnight")
            if asset:
                break
        else:
            raise ValueError("no release with the full CVE list found")
        log.info("%s: baseline %s (%d MB)", self.name, asset["name"], int(asset.get("size", 0)) >> 20)
        # No prefilter on the CVE id year: ids are assigned years before publication (e.g. CVE-2023-* published in 2026).
        with tempfile.TemporaryDirectory(dir=os.environ.get(TMP_ENV)) as tmp:
            outer = Path(tmp) / "all.zip.zip"
            http.download(asset["browser_download_url"], outer, client=self.http)
            with zipfile.ZipFile(outer) as zo:
                inner_infos = [i for i in zo.infolist() if i.filename.endswith(".zip")]
                if inner_infos:  # zip inside a zip: extract the inner one to disk first (random access needs a real file)
                    info = inner_infos[0]
                    _check_member(info, MAX_INNER_ZIP_BYTES)
                    inner = Path(tmp) / "all.zip"   # fixed name: nothing from the archive becomes a path
                    written = 0
                    with zo.open(info) as src, open(inner, "wb") as dst:
                        while chunk := src.read(1 << 20):
                            written += len(chunk)
                            if written > MAX_INNER_ZIP_BYTES:
                                raise http.TooLarge(f"inner zip larger than {MAX_INNER_ZIP_BYTES:,} bytes")
                            dst.write(chunk)
                    source = inner
                else:
                    source = outer
            if source is not outer:
                outer.unlink(missing_ok=True)   # free the disk: only the extracted inner zip is read
            yield from self._records_in_zip(source, published_since=window_start)

    @staticmethod
    def _records_in_zip(
        path: Path, *, seen: set[str] | None = None, newer_wins: bool = False,
        published_since: datetime | None = None,
    ) -> Iterable[dict[str, Any]]:
        with zipfile.ZipFile(path) as z:
            infos = [i for i in z.infolist()
                     if i.filename.endswith(".json") and i.filename.rsplit("/", 1)[-1].startswith("CVE-")]
            log.info("cve_program: %d records in %s", len(infos), path.name)
            for info in infos:
                n = info.filename
                try:
                    rec = json.loads(_read_member(z, info, MAX_RECORD_BYTES))
                except (ValueError, KeyError) as exc:
                    log.warning("cve_program: unreadable %s: %s", n, exc)
                    continue
                meta = rec.get("cveMetadata") or {}
                cve = meta.get("cveId")
                if not cve:
                    continue
                if published_since is not None:
                    pub = parse_ts(meta.get("datePublished"))
                    if pub is None or pub < published_since:
                        continue
                if seen is not None:
                    if cve in seen and not newer_wins:
                        continue
                    seen.add(cve)
                yield rec

    # -- convert --------------------------------------------------------------
    def convert(self, raw: dict[str, Any]) -> Item | None:
        meta = raw["cveMetadata"]
        cve = str(meta["cveId"]).strip().upper()
        state = str(meta.get("state", "")).upper()
        if state == "REJECTED":
            self.rejected.add(item_id(cve=cve))   # a stored copy is flagged and hidden (step 8)
            return None
        if state != "PUBLISHED":
            return None   # RESERVED: nothing to show yet
        if self._stored_rejected and item_id(cve=cve) in self._stored_rejected:
            self.published_again.add(item_id(cve=cve))
        cna = (raw.get("containers") or {}).get("cna") or {}
        published = parse_ts(meta.get("datePublished"))
        if published is None:
            return None
        description = _english_description(cna)
        title = _clean(cna.get("title")) or _title_from_description(description, cve)
        score, label, version, vector = _cna_cvss(cna)

        vendors: list[str] = []
        products: list[str] = []
        for a in cna.get("affected") or []:
            v, p = _clean(a.get("vendor")), _clean(a.get("product"))
            if v.lower() not in _PLACEHOLDERS:
                vendors.append(v)
            if p.lower() not in _PLACEHOLDERS:
                products.append(p)

        extra: dict[str, Any] = {}
        cwes = [d["cweId"] for pt in cna.get("problemTypes") or [] for d in pt.get("descriptions") or [] if d.get("cweId")]
        if cwes:
            extra["cwes"] = list(dict.fromkeys(cwes))
        if meta.get("assignerShortName"):
            extra["cve_assigner"] = meta["assignerShortName"]
        refs = [r["url"] for r in cna.get("references") or [] if r.get("url")]
        if refs:
            extra["cve_references"] = list(dict.fromkeys(refs))[:MAX_REFERENCES]
        if vector:
            extra["cvss_vector"] = vector
            extra["cvss_version"] = version

        return Item(
            id=item_id(cve=cve),
            type=ItemType.VULNERABILITY,
            title=title,
            summary=description,
            identifiers=[cve],
            published_at=published,
            source_updated_at=parse_ts(meta.get("dateUpdated")),
            severity_score=score,
            severity_label=SeverityLabel(label) if label else severity_label_for(score),
            severity_origin=SeverityOrigin.VENDOR if score is not None else None,
            vendors=vendors,
            products=products,
            sources=[SourceRef(source=self.name, url=RECORD_URL.format(cve=cve), fetched_at=datetime.now(timezone.utc))],
            extra=extra,
        )
