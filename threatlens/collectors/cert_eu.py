"""CERT-EU security advisories (RSS) — Stage 2 step 10c.

Source:   https://cert.europa.eu/publications/security-advisories-rss — RSS 2.0, the newest 10
          advisories (~3 a month, all serious: nginx, Citrix NetScaler, Java in Nov 2026). The
          feed text is cut at ~160 characters, so each advisory page (~20 KB) is read once, only
          for its CVE ids; pages already read are remembered in the source cursor.
Licence:  "the reuse of this document is authorised under a Creative Commons Attribution 4.0
          International (CC-BY 4.0) licence" (cert.europa.eu/legal-notice, read 2026-11-25).
          Credit CERT-EU and link the original; we store the headline, a short excerpt, the
          CVE ids and the link.

Design decision (2026-11-25, D3): every advisory becomes a "Patch / advisory" item
advisory:CERT-EU-YYYY-NNN and adds a CERT-EU link to the stored CVEs it names. CERT-EU never
creates CVE items or changes a CVE's title, summary, date or score.

Dates: the feed writes 'Wed, 18 Nov 2026 18:30:42 CET'. Python's mail-date parser ignores
CET/CEST (the time would be read as UTC, 1-2 h off), so they are turned into +0100/+0200.

Known gaps: no severity field (the title says "Critical"/"High" in words; items stay unrated);
a CVE stored after its advisory was read is not linked.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from .. import db, http
from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector
from .news import MAX_FEED_BYTES, excerpt, parse_date, parse_feed, plain

log = logging.getLogger(__name__)

FEED_URL = "https://cert.europa.eu/publications/security-advisories-rss"
PAGE = "https://cert.europa.eu/publications/security-advisories/{number}/"
LICENCE_URL = "https://creativecommons.org/licenses/by/4.0/"
MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_CVES = 100
_NUMBER = re.compile(r"^(\d{4}-\d{3,4})$")
_TITLE_NUMBER = re.compile(r"^\s*(\d{4}-\d{3,4})\s*:\s*")
_CVE = re.compile(r"(?<![\w-])CVE-\d{4}-\d{4,7}(?![\w-])", re.I)
_ZONES = {"CEST": "+0200", "CET": "+0100"}
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)  # never applied: later than any stored date


def feed_date(value: str | None) -> datetime | None:
    v = (value or "").strip()
    for name, offset in _ZONES.items():
        if v.endswith(f" {name}"):
            v = v[: -len(name)] + offset
            break
    return parse_date(v)


def number_of(link: str) -> str | None:
    """'2026-022' from https://cert.europa.eu/publications/security-advisories/2026-022/."""
    try:
        parts = urlsplit(link.strip())
    except ValueError:
        return None
    if parts.scheme != "https" or (parts.hostname or "").lower() != "cert.europa.eu":
        return None
    path = parts.path.rstrip("/")
    head, _, last = path.rpartition("/")
    if head != "/publications/security-advisories":
        return None
    return last if _NUMBER.match(last) else None


def cves(*texts: str) -> list[str]:
    return list(dict.fromkeys(m.upper() for t in texts for m in _CVE.findall(t or "")))[:MAX_CVES]


@register
class CertEuCollector(Collector):
    name = "cert_eu"
    interval_minutes = 60
    initial_lookback = None   # the feed is 10 items; every run reads all of it

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        if self.conn is None:
            raise RuntimeError("fetch() needs the database connection that run() sets")
        resp = self.conditional_get(FEED_URL, max_bytes=MAX_FEED_BYTES)
        if resp is None:
            return
        done: dict[str, list[str]] = dict((self.state.get("cursor") or {}).get("page_cves") or {})
        rows = []
        for item in parse_feed(resp.content):
            number = number_of(item["link"])
            published = feed_date(item["pubDate"])
            title = _TITLE_NUMBER.sub("", plain(item["title"]))
            if number is None or published is None or not title:
                continue
            description = plain(item["description"])
            if number not in done:
                try:
                    page = http.get(PAGE.format(number=number), client=self.http, max_bytes=MAX_PAGE_BYTES).text
                    done[number] = cves(page)
                except http.FetchError as exc:   # tried again next run; the feed text still gives an item
                    self.info.setdefault("pages_missing", []).append(number)
                    log.warning("cert_eu: advisory page %s not read: %s", number, exc)
            rows.append({"number": number, "title": title, "description": description, "published": published,
                         "cves": list(dict.fromkeys([*cves(item["title"], description), *done.get(number, [])]))[:MAX_CVES]})
        in_feed = {r["number"] for r in rows}
        self.new_cursor = {"page_cves": {k: v for k, v in done.items() if k in in_feed}}
        known = db.lookup(self.conn, [f"cve:{c}" for r in rows for c in r["cves"]], self.name)
        counts = {"advisories": len(rows), "cves_linked": 0, "cves_already_linked": 0, "cves_not_stored": 0}
        linked: set[str] = set()
        for row in rows:
            yield {"kind": "advisory", **row}
            for cve in row["cves"]:
                iid = f"cve:{cve}"
                if iid in linked:
                    continue
                linked.add(iid)
                stored = known.get(iid)
                if stored is None:
                    counts["cves_not_stored"] += 1
                elif stored.has_source:
                    counts["cves_already_linked"] += 1
                else:
                    counts["cves_linked"] += 1
                    yield {"kind": "cve", "cve": cve, "number": row["number"]}
        self.info.update(counts)

    def convert(self, raw: dict[str, Any]) -> Item | None:
        fetched_at = datetime.now(timezone.utc)
        source = SourceRef(source=self.name, url=PAGE.format(number=raw["number"]), fetched_at=fetched_at)
        if raw["kind"] == "cve":
            return Item(id=item_id(cve=raw["cve"]), type=ItemType.VULNERABILITY, title="", identifiers=[raw["cve"]],
                        published_at=_NOT_A_DATE, sources=[source], extra={"cert_eu_advisory": raw["number"]})
        adv = f"CERT-EU-{raw['number']}"
        return Item(
            id=item_id(advisory=adv), type=ItemType.PATCH, title=f"CERT-EU: {raw['title']}",
            summary=excerpt(raw["description"]), identifiers=[adv, *raw["cves"]], published_at=raw["published"],
            sources=[source],
            extra={"publisher": "CERT-EU", "licence": "CC BY 4.0", "licence_url": LICENCE_URL},
        )
