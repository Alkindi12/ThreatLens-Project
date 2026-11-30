"""Cisco Security Advisories (RSS) — Stage 2 step 10a.

Source:   https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml
          RSS 2.0, the newest 50 advisories (~7 weeks, ~30 a month in Oct-Nov 2026). Each
          description ends with "Security Impact Rating: <word>" and "CVE: <ids>". No key.
Terms:    no reuse licence is published. The advisory's legal disclaimer says copies or
          summaries may lack information and readers should visit the Cisco page. So, as
          for news, only the headline, a short excerpt (EXCERPT_MAX characters), the rating,
          CVE ids and the link are stored, never the advisory text; every item links to Cisco.

Design decisions (2026-11-25, D1):
- Critical and High advisories become feed items (type patch, advisory:CISCO-SA-…),
  about 18 a month.
- Every advisory, any rating, adds a Cisco link and Cisco's rating to the stored CVEs it
  lists. Cisco never creates CVE items and never sets a CVE's title, summary, date or score.

Dates: the feed's pubDate is the advisory's Last Updated time (GMT), so an old advisory
that Cisco updates (e.g. "added to CISA KEV") comes back into the feed window; its first
date is kept, because the stored date only ever moves earlier.

Known gaps: the feed has no CVSS score, so Cisco items carry the rating word only; a CVE
stored after its advisory left the 50-item feed is not linked; an advisory whose rating
changes later keeps the first rating on CVEs it already linked.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from .. import db
from ..model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id
from . import register
from .base import Collector
from .news import MAX_FEED_BYTES, excerpt, parse_date, parse_feed, plain

FEED_URL = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
ADVISORY_PAGE = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{sa}"
CISCO_HOSTS = ("sec.cloudapps.cisco.com", "tools.cisco.com", "www.cisco.com")
FEATURED = ("critical", "high")
MAX_CVES = 100
_RATING = re.compile(r"Security Impact Rating:\s*([A-Za-z]+)", re.I)
_TAIL = re.compile(r"\s*Security Impact Rating:.*$", re.I | re.S)
_CVE = re.compile(r"(?<![\w-])CVE-\d{4}-\d{4,7}(?![\w-])", re.I)
_SA = re.compile(r"^cisco-sa-[A-Za-z0-9-]{3,80}$")
_LABELS = {"critical": SeverityLabel.CRITICAL, "high": SeverityLabel.HIGH,
           "medium": SeverityLabel.MEDIUM, "low": SeverityLabel.LOW}
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)  # never applied: later than any stored date


def advisory_id(link: str) -> str | None:
    """'cisco-sa-vcs-static-cred-hr7EWZ8t' from a Cisco advisory link (tracking query dropped)."""
    try:
        parts = urlsplit(link.strip())
    except ValueError:
        return None
    if parts.scheme not in ("https", "http") or (parts.hostname or "").lower() not in CISCO_HOSTS:
        return None
    sa = parts.path.rstrip("/").rsplit("/", 1)[-1]
    return sa if _SA.match(sa) else None


def feed_date(value: str | None) -> datetime | None:
    """Cisco writes '2026-11-24 22:15:16.0' (GMT; the advisory's Last Updated time), not RFC 822."""
    value = (value or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return parse_date(value)


def rating(description: str) -> str | None:
    m = _RATING.search(description)
    return m.group(1).lower() if m else None


def cves(description: str) -> list[str]:
    return list(dict.fromkeys(m.upper() for m in _CVE.findall(description)))[:MAX_CVES]


def is_featured(row: dict[str, Any]) -> bool:
    return row.get("rating") in FEATURED


@register
class CiscoCollector(Collector):
    name = "cisco"
    interval_minutes = 60
    initial_lookback = None   # the feed is short; every run reads all of it (as the news feeds do)

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        if self.conn is None:
            raise RuntimeError("fetch() needs the database connection that run() sets")
        resp = self.conditional_get(FEED_URL, max_bytes=MAX_FEED_BYTES)
        if resp is None:
            return
        rows = []
        for item in parse_feed(resp.content):
            sa = advisory_id(item["link"]) or advisory_id(item["guid"])
            if sa is None:
                continue
            description = plain(item["description"])
            rows.append({"sa": sa, "title": plain(item["title"]), "description": description,
                         "rating": rating(description), "cves": cves(description),
                         "published": feed_date(item["pubDate"])})
        known = db.lookup(self.conn, [f"cve:{c}" for r in rows for c in r["cves"]], self.name)
        counts = {"advisories": len(rows), "featured": 0, "cves_linked": 0, "cves_already_linked": 0,
                  "cves_not_stored": 0}
        linked: set[str] = set()
        for row in rows:
            if is_featured(row) and row["title"] and row["published"] is not None:
                counts["featured"] += 1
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
                    yield {"kind": "cve", "cve": cve, "sa": row["sa"], "rating": row["rating"]}
        self.info.update(counts)

    def convert(self, raw: dict[str, Any]) -> Item | None:
        fetched_at = datetime.now(timezone.utc)
        source = SourceRef(source=self.name, url=ADVISORY_PAGE.format(sa=raw["sa"]), fetched_at=fetched_at)
        extra = {"cisco_severity": raw["rating"]} if raw["rating"] else {}
        if raw["kind"] == "cve":
            return Item(id=item_id(cve=raw["cve"]), type=ItemType.VULNERABILITY, title="",
                        identifiers=[raw["cve"]], published_at=_NOT_A_DATE, sources=[source], extra=extra)
        label = _LABELS.get(raw["rating"] or "", SeverityLabel.UNRATED)
        title = raw["title"] if raw["title"].lower().startswith("cisco") else f"Cisco: {raw['title']}"
        return Item(
            id=item_id(advisory=raw["sa"]), type=ItemType.PATCH, title=title,
            summary=excerpt(_TAIL.sub("", raw["description"])),
            identifiers=[raw["sa"], *raw["cves"]], published_at=raw["published"],
            severity_label=label, severity_origin=SeverityOrigin.VENDOR if label != SeverityLabel.UNRATED else None,
            vendors=["Cisco"], sources=[source],
            extra={**extra, "publisher": "Cisco PSIRT",
                   "licence": "Cisco advisory: headline, short excerpt and link only"},
        )
