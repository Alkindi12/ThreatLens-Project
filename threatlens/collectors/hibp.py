"""Have I Been Pwned breaches — Stage 2 step 11.

Source:   https://haveibeenpwned.com/api/v3/breaches — every breach HIBP has loaded, one JSON
          list (~1.1 MB, 1,055 breaches on 2026-11-25; 7-15 added a month). No key needed.
          Read every 6 hours with ETag / Last-Modified, so an unchanged list costs one 304.
Licence:  "This work is licensed under a Creative Commons Attribution 4.0 International License
          ... you must identify Have I Been Pwned as the source of the data. Clear and visible
          attribution with a link to haveibeenpwned.com should be present anywhere data from the
          service is used" (haveibeenpwned.com/API/v3, read 2026-11-25). Every item carries the
          publisher, the licence and a link to its HIBP breach page. The terms also forbid
          impersonating other user agents: the shared HTTP client always sends ThreatLens' own.

Design decisions (2026-11-25):
- E1. Sensitive breaches (HIBP keeps them out of public search), spam lists, fabricated,
  retired and unverified breaches are skipped. Stealer-log collections and breaches of malware
  operations are kept (flagged in extra).
- E2. Only breaches added to HIBP in the last 12 months (~120 on the first run).

Each kept breach is one item of type "breach": title, a short excerpt of HIBP's description,
the breach date, account count and the kinds of data exposed. Dates: published = when HIBP
added it (when it became public knowledge here); the breach itself is extra.breach_date.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import quote

from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector
from .news import excerpt
from .news import plain as _plain

LIST_URL = "https://haveibeenpwned.com/api/v3/breaches"
BREACH_PAGE = "https://haveibeenpwned.com/Breach/{name}"
LICENCE_URL = "https://creativecommons.org/licenses/by/4.0/"
MAX_LIST_BYTES = 16 * 1024 * 1024
WINDOW = timedelta(days=365)
MAX_CLASSES = 20
SUMMARY_MAX = 400
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_SKIP_FLAGS = ("IsSensitive", "IsSpamList", "IsFabricated", "IsRetired")


def plain(text: Any) -> str:
    """Tag-free text without NUL bytes (PostgreSQL refuses them; #74 also strips them for every source)."""
    return _plain(str(text or "")).replace("\x00", "")


def parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def skip_reason(b: Any) -> str | None:
    """Why a breach is not used (E1), or None to keep it."""
    if not isinstance(b, dict) or not isinstance(b.get("Name"), str) or not _NAME.match(b["Name"]):
        return "malformed"
    for flag in _SKIP_FLAGS:
        if b.get(flag) is True:
            return flag
    if b.get("IsVerified") is not True:
        return "unverified"
    return None


@register
class HibpCollector(Collector):
    name = "hibp"
    interval_minutes = 360
    initial_lookback = WINDOW

    @staticmethod
    def clock() -> datetime:
        return datetime.now(timezone.utc)

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        now = self.clock()
        since = since or now - WINDOW
        resp = self.conditional_get(LIST_URL, max_bytes=MAX_LIST_BYTES)
        if resp is None:
            return
        breaches = resp.json()
        if not isinstance(breaches, list):
            raise ValueError("HIBP breaches answer is not a list")
        counts: dict[str, int] = {"breaches": len(breaches), "kept": 0, "older_than_window": 0, "unchanged": 0}
        for b in breaches:
            reason = skip_reason(b)
            if reason:
                counts[f"skipped_{reason}"] = counts.get(f"skipped_{reason}", 0) + 1
                continue
            added = parse_ts(b.get("AddedDate"))
            if added is None or added < now - WINDOW:
                counts["older_than_window"] += 1
                continue
            modified = parse_ts(b.get("ModifiedDate")) or added
            if max(added, modified) < since:
                counts["unchanged"] += 1
                continue
            counts["kept"] += 1
            yield {**b, "_added": added, "_modified": modified}
        self.info.update(counts)

    def convert(self, raw: dict[str, Any]) -> Item | None:
        name = raw["Name"]
        page = BREACH_PAGE.format(name=quote(name))
        title = plain(str(raw.get("Title") or name))[:120]
        count = raw.get("PwnCount")
        count = count if isinstance(count, int) and count >= 0 else None
        classes = [plain(c)[:60] for c in raw.get("DataClasses") or [] if isinstance(c, str) and c.strip()][:MAX_CLASSES]
        extra: dict[str, Any] = {
            "hibp_name": name, "data_classes": classes,
            "publisher": "Have I Been Pwned", "licence": "CC BY 4.0", "licence_url": LICENCE_URL,
        }
        if count is not None:
            extra["pwn_count"] = count
        breach_date = str(raw.get("BreachDate") or "")
        if re.match(r"^\d{4}-\d{2}-\d{2}$", breach_date):
            extra["breach_date"] = breach_date
        domain = plain(str(raw.get("Domain") or ""))[:253]
        if domain:
            extra["domain"] = domain
        for flag, key in (("IsStealerLog", "stealer_log"), ("IsMalware", "malware_operation")):
            if raw.get(flag) is True:
                extra[key] = True
        accounts = f": {count:,} accounts" if count else ""
        return Item(
            id=item_id(url=page), type=ItemType.BREACH, title=f"{title} data breach{accounts}",
            summary=excerpt(plain(str(raw.get("Description") or "")), SUMMARY_MAX),
            published_at=raw["_added"], source_updated_at=raw["_modified"],
            sources=[SourceRef(source=self.name, url=page, fetched_at=datetime.now(timezone.utc))],
            extra=extra,
        )
