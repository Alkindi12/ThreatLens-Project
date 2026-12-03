"""News collectors (RSS) — issue #10. One shared collector, one configured feed per source.

Stored per article: headline, a short excerpt (at most EXCERPT_MAX characters of
the feed's own summary), the link, the date and any CVE ids mentioned. Never
the article text; article pages are never fetched. Only the feed URL is read,
with ThreatLens' own User-Agent. The page must escape all of it before display.

Licences (checked 2026-11-17; design decision: only feeds whose terms allow reuse):
- NCSC (UK): "you may use or reuse the content published on the Websites without
  prior permission but must adhere to ... the Open Government Licence (OGL) v3.0.
  You must acknowledge the source of the content and include a link to the Open
  Government Licence" (ncsc.gov.uk/section/about-this-website/terms-and-conditions).
  Logos and third-party images are excluded; we store neither.
- CISA (US): works of the US federal government have no copyright
  (17 U.S.C. § 105). CISA's site states no other terms; third-party material
  inside an advisory is not ours to reuse, so only the opening excerpt is kept.
- BleepingComputer: OFF. Its Terms of Use (updated 2014-01-22) forbid storing
  content except for personal, non-commercial use and building an index of it
  without written permission. Turn on only after written permission.
- The Hacker News: OFF. Its terms page refuses automated readers, so the terms
  are unread. Turn on only after the owner has read them (or has permission).
- CISA ICS advisories (1.1, 2026-12-01): US government work, as above. Stored as advisories
  ("patch" type), not news: about 6 a week, one per vendor product, each naming its CVEs.
- CERT-FR (France): "les contenus de ce site sont proposés sous licence etalab-2.0" (Licence
  Ouverte 2.0: reuse with attribution), except third-party material (cert.cyber.gouv.fr, read
  2026-12-01). NCSC-NL (Netherlands): CC0 unless stated otherwise, attribution not required
  (ncsc.nl/copyright, read 2026-12-01). Both configured but OFF: titles and text are in French /
  Dutch, and the feed format was not yet checked against a saved sample.
- Not added (2026-12-01): Australian Cyber Security Centre (terms page did not load), Canadian
  Centre for Cyber Security (terms page 404), JPCERT/CC (no reuse terms found; RSS 1.0).
- Checked 2026-11-25 (Stage 2 step 11, design decision E3: configured but OFF):
  SecurityWeek: "All Rights Reserved", no reuse terms. The Record: owned by
  Recorded Future, whose terms forbid redistribution. Krebs on Security: no
  terms published, and the feed carries whole articles. Dark Reading: refuses
  automated readers (403), terms unread. Turn one on only with written permission.
"""

from __future__ import annotations

import html
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Iterable
from urllib.parse import urlsplit

from defusedxml import ElementTree as SafeET

from .. import attack, http
from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector

log = logging.getLogger(__name__)

EXCERPT_MAX = 300
MAX_PAGE_BYTES = 4 * 1024 * 1024
MAX_CVES = 20
MAX_FEED_BYTES = 5_000_000
MAX_AGE = timedelta(days=365)      # a feed may still list years-old reports; keep the last year
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class Feed:
    name: str                       # source name; also the collector name
    publisher: str
    url: str
    licence: str
    licence_url: str | None
    enabled: bool
    note: str = ""
    skip_title: str | None = None   # regex for non-news items (e.g. webinar promotions)
    excerpt_after: str | None = None  # regex; the excerpt starts after its first match (skips page boilerplate)
    attack_hosts: tuple[str, ...] = ()  # read each item's page once for the ATT&CK technique ids it lists (step 12)
    item_type: ItemType = ItemType.NEWS  # advisory feeds (CISA ICS) store "patch" items
    title_prefix: str = ""              # e.g. "ICS advisory: " before a title that is only a product name


# Announcements that are not threat news (events, campaigns, reports, staffing). Only these are left
# out; warnings, guidance and incidents are kept (checked against 30 real titles, 2026-12-01).
_CISA_NEWS_SKIP = (r"\b(Awareness Month|Cyber Storm|Kicks Off|Hosts|Launches|Unveils|Whitepaper|Reporting Form|"
                   r"Strategy|Exercise|Webinar|Conference|Summit|Hiring|Welcomes|Appoints|Celebrates|"
                   r"Statement (?:from|by)|Remarks)\b")
_NCSC_SKIP = (r"^(Introducing\b|Help the NCSC\b|NCSC scheme\b|Join (?:us|the)\b)|\b(scheme documents|now available|"
              r"Awareness Month|webinar|conference|CYBERUK|Annual Review|research problem book)\b")


FEEDS: tuple[Feed, ...] = (
    Feed("ncsc", "NCSC (UK)", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
         "Open Government Licence v3.0",
         "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/", True, skip_title=_NCSC_SKIP),
    Feed("cisa_news", "CISA", "https://www.cisa.gov/news.xml",
         "US government work (17 U.S.C. § 105)", None, True, skip_title=_CISA_NEWS_SKIP),
    Feed("cisa_advisories", "CISA", "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml",
         "US government work (17 U.S.C. § 105)", None, True, excerpt_after=r"\bExecutive Summary\b",
         attack_hosts=("www.cisa.gov",)),
    Feed("cisa_ics", "CISA", "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
         "US government work (17 U.S.C. § 105)", None, True, excerpt_after=r"\bSummary\b",
         item_type=ItemType.PATCH, title_prefix="ICS advisory: "),
    Feed("cert_fr", "CERT-FR", "https://cert.cyber.gouv.fr/alerte/feed/", "Licence Ouverte 2.0 (etalab-2.0)",
         "https://www.etalab.gouv.fr/licence-ouverte-open-licence/", False,
         note="off: French titles and text; turn on if your readers read French (check the feed against a sample first)"),
    Feed("ncsc_nl", "NCSC (NL)", "https://advisories.ncsc.nl/rss/advisories", "CC0 1.0 (ncsc.nl/copyright)",
         "https://creativecommons.org/publicdomain/zero/1.0/", False,
         note="off: Dutch titles and text; turn on if your readers read Dutch (check the feed against a sample first)"),
    Feed("bleepingcomputer", "BleepingComputer", "https://www.bleepingcomputer.com/feed/",
         "Terms of Use: written permission required", None, False,
         note="off until BleepingComputer grants written permission"),
    Feed("thehackernews", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews",
         "unknown (terms page not readable by automated readers)", None, False,
         note="off until the owner has read the terms", skip_title=r"\bwebinar\b"),
    Feed("securityweek", "SecurityWeek", "https://www.securityweek.com/feed/",
         "All Rights Reserved; no reuse terms", None, False, note="off until SecurityWeek grants written permission"),
    Feed("therecord", "The Record", "https://therecord.media/feed",
         "Recorded Future terms forbid redistribution", None, False, note="off until Recorded Future grants written permission"),
    Feed("krebsonsecurity", "Krebs on Security", "https://krebsonsecurity.com/feed/",
         "no terms published", None, False, note="off until Brian Krebs grants written permission"),
    Feed("darkreading", "Dark Reading", "https://www.darkreading.com/rss.xml",
         "unknown (terms page refuses automated readers)", None, False, note="off until the owner has read the terms"),
)


def plain(text: str | None) -> str:
    return _SPACE.sub(" ", html.unescape(_TAG.sub(" ", text or ""))).strip()


def excerpt(text: str, limit: int = EXCERPT_MAX) -> str:
    """At most `limit` characters, cut at a word boundary, with an ellipsis when cut."""
    text = text.replace("[...]", "").replace("[…]", "").strip()
    if len(text) <= limit:
        return text
    cut = text[: limit - 1].rsplit(" ", 1)[0].rstrip(" ,;:.-")
    return f"{cut}…"


def parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def cve_ids(*texts: str) -> list[str]:
    seen: dict[str, None] = {}
    for t in texts:
        for m in _CVE.findall(t or ""):
            seen.setdefault(m.upper(), None)
    return list(seen)[:MAX_CVES]


def parse_feed(body: bytes) -> list[dict[str, str]]:
    """RSS 2.0 <item>s as dicts (title, link, description, pubDate, guid). defusedxml refuses
    entity tricks (billion laughs, external entities) that a hostile feed could carry."""
    if len(body) > MAX_FEED_BYTES:
        raise ValueError(f"feed is {len(body)} bytes, more than {MAX_FEED_BYTES}; wrong URL?")
    root = SafeET.fromstring(body)
    items = root.findall("./channel/item")
    if root.tag != "rss" or root.find("channel") is None:
        raise ValueError(f"not an RSS 2.0 feed (root <{root.tag}>)")
    return [{k: (it.findtext(k) or "") for k in ("title", "link", "description", "pubDate", "guid")} for it in items]


class NewsCollector(Collector):
    """Base for one RSS feed. Subclasses only set `feed` (see make_collector)."""

    feed: Feed
    interval_minutes = 60
    initial_lookback = None   # every run reads the whole (short) feed; see fetch()

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        # The whole feed every time, not "since the watermark": feeds stamp many items
        # with a midday date that can be earlier than when they appear. Upserts are
        # idempotent, so re-reading 10-30 items costs nothing.
        resp = self.conditional_get(self.feed.url, max_bytes=MAX_FEED_BYTES)  # stops reading at the limit
        if resp is None:
            return
        now = datetime.now(timezone.utc)
        rows = parse_feed(resp.content)
        self._attack_done: dict[str, list[str]] = dict((self.state.get("cursor") or {}).get("attack_pages") or {})
        self.info.update(items_in_feed=len(rows), too_old=0, skipped_titles=0)
        skip = re.compile(self.feed.skip_title, re.I) if self.feed.skip_title else None
        for row in rows:
            published = parse_date(row["pubDate"])
            if published is not None and published < now - MAX_AGE:
                self.info["too_old"] += 1
                continue
            if skip and skip.search(row["title"]):
                self.info["skipped_titles"] += 1
                continue
            yield {**row, "_published": published or now, "_attack": self._attack_ids(row)}
        if self.feed.attack_hosts:
            in_feed = {(r["link"] or r["guid"]).strip() for r in rows}
            self.new_cursor = {"attack_pages": {k: v for k, v in self._attack_done.items() if k in in_feed}}

    def _attack_ids(self, row: dict[str, str]) -> list[str]:
        """ATT&CK technique ids listed on the item's own page (CISA joint advisories list 7-43).

        Each page is read once; the ids are kept in the source cursor. A page that cannot be
        read is tried again next run. Only pages on `attack_hosts` over HTTPS are read."""
        if not self.feed.attack_hosts:
            return []
        link = (row["link"] or row["guid"]).strip()
        try:
            parts = urlsplit(link)
        except ValueError:
            return []
        if parts.scheme != "https" or (parts.hostname or "").lower() not in self.feed.attack_hosts:
            return []
        if link not in self._attack_done:
            try:
                page = http.get(link, client=self.http, max_bytes=MAX_PAGE_BYTES).text
            except http.FetchError as exc:
                self.info.setdefault("attack_pages_missing", []).append(link[-80:])
                log.warning("%s: page not read for ATT&CK ids: %s", self.name, exc)
                return []
            self._attack_done[link] = attack.ids_in(page)
        return list(self._attack_done[link])

    def convert(self, raw: dict[str, Any]) -> Item | None:
        link = raw["link"].strip() or raw["guid"].strip()
        title = plain(raw["title"])
        if not link.startswith(("https://", "http://")) or not title:
            return None
        description = plain(raw["description"])
        start = re.search(self.feed.excerpt_after, description) if self.feed.excerpt_after else None
        lead = description[start.end():].strip() if start else description
        return Item(
            id=item_id(url=link),
            type=self.feed.item_type,
            title=self.feed.title_prefix + title,
            summary=excerpt(lead),
            identifiers=cve_ids(title, description),
            published_at=raw["_published"],
            sources=[SourceRef(source=self.name, url=link, fetched_at=datetime.now(timezone.utc))],
            extra={"publisher": self.feed.publisher, "licence": self.feed.licence,
                   **({"licence_url": self.feed.licence_url} if self.feed.licence_url else {}),
                   **({"attack_techniques": attack.describe(raw["_attack"])} if raw.get("_attack") else {})},
        )


def make_collector(feed: Feed) -> type[NewsCollector]:
    cls = type(f"{feed.name.title().replace('_', '')}News", (NewsCollector,), {"name": feed.name, "feed": feed})
    cls.__module__ = __name__
    return cls


#: Every configured feed, enabled or not (tests and docs use it); only enabled ones are registered.
COLLECTORS: dict[str, type[NewsCollector]] = {f.name: make_collector(f) for f in FEEDS}
for _feed in FEEDS:
    if _feed.enabled:
        register(COLLECTORS[_feed.name])
