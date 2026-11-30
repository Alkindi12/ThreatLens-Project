"""RSS and JSON feeds for people who do not open the page (Stage 5).

Written next to index.json from the same cards, so they cost no extra database reads:

    feed.xml       RSS 2.0      the newest MAX_ITEMS items, by publication time
    feed.json      JSON Feed 1.1  the same items
    critical.xml   RSS 2.0      only exploited or critical items, newest first; an old CVE that
    critical.json  JSON Feed 1.1  becomes exploited counts from its KEV date

One entry per item (the id is the guid), so a reader shows each item once and the many small
card changes (a new source, a score) do not repeat it. Item links open the item on the page
when $THREATLENS_SITE_URL (https) is set; without it entries carry no link.

Security: every value comes from sources and is untrusted. Feed readers show an RSS
description as HTML, so the description is HTML-escaped text (the XML writer escapes it once
more): a reader shows "<script>" as those characters. Titles are plain text with every "<"
that could open a tag replaced. Characters XML 1.0 does not allow are removed.
"""

from __future__ import annotations

import html
import json
import os
import re
import xml.etree.ElementTree as ET  # nosec B405 # writing only; nothing is parsed
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import quote

MAX_ITEMS = 100
SITE_ENV = "THREATLENS_SITE_URL"
TITLE = "ThreatLens"
FILES = ("feed.xml", "feed.json", "critical.xml", "critical.json")
_TAGLIKE = re.compile(r"<(?=[A-Za-z/!?])")   # "<" that could open a tag; "<= 1.2" stays
_BAD_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")
SEV_TEXT = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "unrated": "Not rated"}
TYPE_TEXT = {"vulnerability": "Vulnerability", "exploited_vulnerability": "Exploited vulnerability",
             "patch": "Patch", "news": "News", "breach": "Data breach"}


def site_url(env: Mapping[str, str] | None = None) -> str | None:
    """The public page address from $THREATLENS_SITE_URL, or None when unset or not plain https."""
    env = os.environ if env is None else env
    url = (env.get(SITE_ENV) or "").strip()
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?", url) or len(url) > 200:
        return None
    return url if url.endswith("/") else url + "/"


def _ts(v: str) -> datetime:
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def _clean(text: Any, limit: int = 1000) -> str:
    s = _BAD_XML.sub("", str(text or ""))
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _title(card: Mapping[str, Any]) -> str:
    t = _TAGLIKE.sub("‹", _clean(card.get("title"), 300))
    first = (card.get("ids") or [""])[0]
    return f"{first}: {t}" if first and not t.startswith(first) else t


def _summary(card: Mapping[str, Any]) -> str:
    """Plain-text lines: what kind, how bad, who, which IDs."""
    sev = SEV_TEXT.get(card.get("sev"), str(card.get("sev")))
    score = card.get("score")
    parts = [TYPE_TEXT.get(card.get("type"), str(card.get("type"))), sev + (f" ({score:g})" if score is not None else "")]
    if card.get("exploited"):
        since = card.get("exploited_since")
        parts.append("Exploited in the wild" + (f" (CISA KEV since {since[:10]})" if since else ""))
    if card.get("epss") is not None:
        parts.append(f"EPSS {card['epss'] * 100:.0f} %")
    lines = [" · ".join(parts)]
    who = list(card.get("vendors") or [])[:5] + list(card.get("products") or [])[:5]
    if who:
        lines.append("Affects: " + ", ".join(map(str, who)))
    if card.get("categories"):
        lines.append("Category: " + ", ".join(map(str, card["categories"][:5])))
    if card.get("ids"):
        lines.append("IDs: " + ", ".join(map(str, card["ids"][:10])))
    return _clean("\n".join(lines), 2000)


def is_critical(card: Mapping[str, Any]) -> bool:
    return bool(card.get("exploited")) or card.get("sev") == "critical"


def _when(card: Mapping[str, Any], *, critical: bool) -> datetime:
    t = _ts(card["published"])
    if critical and card.get("exploited_since"):
        try:
            t = max(t, _ts(card["exploited_since"] if "T" in card["exploited_since"]
                           else card["exploited_since"] + "T00:00:00Z"))
        except ValueError:
            pass
    return t


def select(cards: Iterable[Mapping[str, Any]], *, critical: bool, limit: int = MAX_ITEMS) -> list[tuple[datetime, Mapping[str, Any]]]:
    rows = [(_when(c, critical=critical), c) for c in cards if not critical or is_critical(c)]
    rows.sort(key=lambda r: (r[0], r[1]["id"]), reverse=True)
    return rows[:limit]


def _link(base: str | None, card: Mapping[str, Any]) -> str | None:
    return f"{base}#item={quote(card['id'], safe='')}" if base else None


def rss(rows: list[tuple[datetime, Mapping[str, Any]]], *, name: str, now: datetime, base: str | None) -> bytes:
    root = ET.Element("rss", version="2.0")
    ch = ET.SubElement(root, "channel")
    ET.SubElement(ch, "title").text = name
    ET.SubElement(ch, "link").text = base or "https://github.com/"
    ET.SubElement(ch, "description").text = f"{name}: cyber-threat items from public sources"
    ET.SubElement(ch, "lastBuildDate").text = format_datetime(now.astimezone(timezone.utc), usegmt=True)
    ET.SubElement(ch, "ttl").text = "60"
    for when, c in rows:
        it = ET.SubElement(ch, "item")
        ET.SubElement(it, "title").text = _title(c)
        link = _link(base, c)
        if link:
            ET.SubElement(it, "link").text = link
        ET.SubElement(it, "guid", isPermaLink="false").text = _clean(c["id"], 200)
        ET.SubElement(it, "pubDate").text = format_datetime(when.astimezone(timezone.utc), usegmt=True)
        ET.SubElement(it, "description").text = html.escape(_summary(c)).replace("\n", "<br>")
        for cat in (c.get("categories") or [])[:5]:
            ET.SubElement(it, "category").text = _clean(cat, 100)
    return b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="utf-8", short_empty_elements=True)


def json_feed(rows: list[tuple[datetime, Mapping[str, Any]]], *, name: str, base: str | None, path: str) -> bytes:
    doc: dict[str, Any] = {"version": "https://jsonfeed.org/version/1.1", "title": name,
                           "description": f"{name}: cyber-threat items from public sources", "items": []}
    if base:
        doc["home_page_url"] = base
        doc["feed_url"] = f"{base}data/{path}"
    for when, c in rows:
        item: dict[str, Any] = {"id": _clean(c["id"], 200), "title": _title(c), "content_text": _summary(c),
                                "date_published": when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                                "tags": [_clean(t, 100) for t in (c.get("categories") or [])[:5]]}
        link = _link(base, c)
        if link:
            item["url"] = link
        doc["items"].append(item)
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()


def write(root: Path, cards: list[Mapping[str, Any]], now: datetime, *, env: Mapping[str, str] | None = None) -> dict[str, int]:
    """Write the four feed files into `root`; return {file: entries}."""
    from .publish import write_atomic   # late import: publish imports this module
    base = site_url(env)
    out = {}
    for critical, stem, name in ((False, "feed", TITLE), (True, "critical", f"{TITLE}: exploited or critical")):
        rows = select(cards, critical=critical)
        write_atomic(root / f"{stem}.xml", rss(rows, name=name, now=now, base=base))
        write_atomic(root / f"{stem}.json", json_feed(rows, name=name, base=base, path=f"{stem}.json"))
        out[stem] = len(rows)
    return out
