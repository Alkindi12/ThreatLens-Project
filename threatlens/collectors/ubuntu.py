"""Ubuntu Security Notices (USN) — Stage 2 step 10b. Enrichment only.

Source:   https://ubuntu.com/security/notices.json?limit=N&offset=M — notices newest first by
          publish time (published = naive ISO time, UTC), each with `cves_ids`. No key.
          ~430 notices a month in Nov 2026; kernel notices can list thousands of CVEs.
          Pages are heavy (~125 KB a notice, mostly package lists), so only pages down to
          the watermark are read: a normal hour is one page.
          Not OSV: on 2026-11-24 OSV marked all 8,438 Ubuntu notices modified at once and its
          Ubuntu all.zip is 845 MB, so a "modified since" reader would download everything.
Licence:  Canonical's security notices data is CC BY-SA 4.0
          (https://github.com/canonical/ubuntu-security-notices). Only facts are stored: that a
          stored CVE has an Ubuntu fix, and a link to Ubuntu's CVE page. No notice text.

Design decision (2026-11-25, D2): Ubuntu never creates feed items. A notice marks each stored
CVE it fixes: Ubuntu link + "fix available" (extra.ubuntu_fix_available, silent). A CVE already
linked to Ubuntu is not written again. Never sets a CVE's title, summary, date or score.

Known gap: a CVE stored after its notice was read is not linked (as for Red Hat).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .. import db, http
from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector

LIST_URL = "https://ubuntu.com/security/notices.json"
CVE_PAGE = "https://ubuntu.com/security/{cve}"
PER_PAGE = 20
MAX_PAGES = 150                  # 3,000 notices: ~7 months; a guard against loops
MAX_PAGE_BYTES = 64 * 1024 * 1024
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)  # never applied: later than any stored date


def parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def notice_cves(notice: dict[str, Any]) -> list[str]:
    out = []
    for c in notice.get("cves_ids") or []:
        c = str(c).strip().upper()
        try:
            item_id(cve=c)
        except ValueError:
            continue
        out.append(c)
    return list(dict.fromkeys(out))


@register
class UbuntuCollector(Collector):
    name = "ubuntu"
    interval_minutes = 60
    initial_lookback = timedelta(days=30)
    overlap = timedelta(hours=6)      # a notice can be listed a little after its publish time
    enrich_only = True

    def pages(self, since: datetime) -> Iterable[list[dict[str, Any]]]:
        """Notices published at or after `since`, newest first, one API page at a time."""
        for page in range(MAX_PAGES):
            data = http.get(LIST_URL, client=self.http, params={"limit": PER_PAGE, "offset": page * PER_PAGE},
                            max_bytes=MAX_PAGE_BYTES).json()
            rows = data.get("notices") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                raise ValueError("Ubuntu notices.json has no 'notices' list")
            fresh = []
            older = False
            for n in rows:
                when = parse_ts(n.get("published")) if isinstance(n, dict) else None
                if when is None:
                    continue
                if when < since:
                    older = True
                    continue
                fresh.append(n)
            yield fresh
            if older or len(rows) < PER_PAGE:
                return
        raise RuntimeError(f"Ubuntu notices did not reach {since.isoformat()} within {MAX_PAGES} pages")

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        since = since or datetime.now(timezone.utc) - (self.lookback() or timedelta(days=30))
        if self.conn is None:
            raise RuntimeError("fetch() needs the database connection that run() sets")
        counts = {"notices": 0, "skipped_hidden": 0, "cves_linked": 0, "cves_already_linked": 0, "cves_not_stored": 0}
        seen: set[str] = set()
        for page in self.pages(since):
            notices = []
            for n in page:
                if n.get("is_hidden") is True:
                    counts["skipped_hidden"] += 1
                    continue
                notices.append(n)
            counts["notices"] += len(notices)
            ids = [f"cve:{c}" for n in notices for c in notice_cves(n) if f"cve:{c}" not in seen]
            known = db.lookup(self.conn, ids, self.name)   # only the CVEs these notices name
            for iid in dict.fromkeys(ids):
                seen.add(iid)
                stored = known.get(iid)
                if stored is None:
                    counts["cves_not_stored"] += 1
                elif stored.has_source:
                    counts["cves_already_linked"] += 1
                else:
                    counts["cves_linked"] += 1
                    yield {"cve": iid.removeprefix("cve:")}
        self.info.update(counts)

    def convert(self, raw: dict[str, Any]) -> Item | None:
        cve = raw["cve"]
        return Item(
            id=item_id(cve=cve), type=ItemType.VULNERABILITY, title="", identifiers=[cve],
            published_at=_NOT_A_DATE, extra={"ubuntu_fix_available": True},
            sources=[SourceRef(source=self.name, url=CVE_PAGE.format(cve=cve), fetched_at=datetime.now(timezone.utc))],
        )
