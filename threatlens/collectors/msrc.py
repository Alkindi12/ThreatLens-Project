"""Microsoft Security Response Center (MSRC) collector — issue #8.

Source:   https://api.msrc.microsoft.com/cvrf/v3.0/  (no key)
          /updates          list of monthly release documents (~55 KB, 217 in Nov 2026)
          /cvrf/{ID}        one release in CVRF JSON (1.5-32 MB, growing; ID like "2026-Nov")
Limits:   none published. No ETag / Last-Modified (cache-control: no-store).
Terms:    none published for the data; the site credits MSRC and links every item
          to the Security Update Guide.

Design decisions (2026-11-17):
- One item per CVE, shared with the other CVE sources. For CVEs that Microsoft
  itself assigned (CVRF note type 8 = "Microsoft") MSRC supplies title,
  description, the vendor CVSS score, product family and vendor.
- Third-party CVEs that Microsoft only ships fixes for (Azure Linux packages,
  Chromium in Edge, ...) never create items and never overwrite text or score;
  a CVE already stored only gains the MSRC source link and release month.
- "Exploited: Yes" in Microsoft's threat field sets exploited (KEV adds the date).
- One "patch" item per monthly release summarises it (advisory:MSRC-2026-NOV).

Download control: `CurrentReleaseDate` is re-stamped on most documents every
day, so it is no change signal. Documents in the lookback window are fetched
when new, then refreshed every REFRESH_RECENT (released in the last
RECENT_DAYS) or REFRESH_OLDER. A document whose bytes did not change (sha256
in source_state.cursor) is not parsed again.
"""

from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .. import db, http
from ..model import Item, ItemType, SeverityOrigin, SourceRef, item_id, severity_label_for
from . import register
from .base import Collector

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
UPDATES_URL = f"{API}/updates"
DOC_URL = f"{API}/cvrf/{{doc}}"
CVE_PAGE = "https://msrc.microsoft.com/update-guide/vulnerability/{cve}"
RELEASE_PAGE = "https://msrc.microsoft.com/update-guide/releaseNote/{doc}"
HEADERS = {"Accept": "application/json"}
MAX_DOCUMENT_BYTES = 256 * 1024 * 1024  # monthly documents grow fast (Oct 2026: 32 MB); far above today

RECENT_DAYS = 62                       # roughly the current and the previous Patch Tuesday
REFRESH_RECENT = timedelta(hours=24)
REFRESH_OLDER = timedelta(days=7)
MICROSOFT_CNA = "Microsoft"
# Not a real date: later than any stored one, so merge() keeps the stored published_at.
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)
_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")


def parse_ts(value: str | None) -> datetime | None:
    """CVRF dates: '2026-11-10T08:00:00Z', '2026-11-10T08:00:00' (UTC) or '0001-01-01T00:00:00' (= none)."""
    if not value or value.startswith("0001-"):
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def plain(text: str | None) -> str:
    """CVRF notes are HTML fragments: strip tags, unescape, collapse spaces."""
    return _SPACE.sub(" ", html.unescape(_TAG.sub(" ", text or ""))).strip()


def _notes(vuln: dict[str, Any], note_type: int) -> list[str]:
    return [n.get("Value") or "" for n in vuln.get("Notes") or [] if n.get("Type") == note_type]


def cna(vuln: dict[str, Any]) -> str | None:
    """Who assigned the CVE (CVRF note type 8): 'Microsoft', 'Chrome', 'Linux', ..."""
    values = _notes(vuln, 8)
    return values[0].strip() if values and values[0].strip() else None


def is_exploited(vuln: dict[str, Any]) -> bool:
    """Threat type 1 reads 'Publicly Disclosed:No;Exploited:Yes;Latest Software Release:...'."""
    for t in vuln.get("Threats") or []:
        if t.get("Type") == 1 and "exploited:yes" in ((t.get("Description") or {}).get("Value") or "").lower().replace(" ", ""):
            return True
    return False


def ms_severity(vuln: dict[str, Any]) -> str | None:
    """Microsoft's own rating (threat type 3): the worst across products."""
    order = {"critical": 4, "important": 3, "moderate": 2, "low": 1}
    best: str | None = None
    for t in vuln.get("Threats") or []:
        v = ((t.get("Description") or {}).get("Value") or "").strip()
        if t.get("Type") == 3 and v.lower() in order and (best is None or order[v.lower()] > order[best.lower()]):
            best = v
    return best


def max_cvss(vuln: dict[str, Any]) -> float | None:
    scores = [float(s["BaseScore"]) for s in vuln.get("CVSSScoreSets") or [] if s.get("BaseScore")]
    return max(scores) if scores else None


def first_published(vuln: dict[str, Any], fallback: datetime) -> datetime:
    dates = [d for d in (parse_ts(r.get("Date")) for r in vuln.get("RevisionHistory") or []) if d]
    return min(dates) if dates else fallback


@register
class MsrcCollector(Collector):
    name = "msrc"
    interval_minutes = 60              # one small list request; documents only when due
    initial_lookback = timedelta(days=365)
    batch_size = 500

    # -- which documents ---------------------------------------------------------
    def due_documents(self, updates: list[dict[str, Any]], cursor: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
        window = self.lookback() or timedelta(days=365)
        due = []
        for u in updates:
            released = parse_ts(u.get("InitialReleaseDate"))
            if released is None or released < now - window or released > now:
                continue
            seen = cursor.get(u["ID"])
            if seen is None:
                due.append(u)
                continue
            age = now - released
            last = datetime.fromisoformat(seen["fetched_at"])
            if now - last >= (REFRESH_RECENT if age <= timedelta(days=RECENT_DAYS) else REFRESH_OLDER):
                due.append(u)
        return sorted(due, key=lambda u: parse_ts(u["InitialReleaseDate"]))  # oldest first

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        listing = http.get(UPDATES_URL, client=self.http, headers=HEADERS).json()
        updates = listing.get("value") if isinstance(listing, dict) else None
        if not isinstance(updates, list) or not updates:
            raise ValueError("MSRC /updates has no 'value' list; API changed?")
        old_cursor: dict[str, Any] = dict(self.state.get("cursor") or {})
        cursor = dict(old_cursor)
        due = self.due_documents(updates, old_cursor, now)
        self.info.update(documents_listed=len(updates), documents_due=[u["ID"] for u in due],
                         documents_unchanged=[], third_party_not_stored=0,
                         third_party_already_linked=0)

        for u in due:
            doc_id = u["ID"]
            resp = http.get(DOC_URL.format(doc=doc_id), client=self.http, headers=HEADERS,
                            max_bytes=MAX_DOCUMENT_BYTES)
            digest = hashlib.sha256(resp.content).hexdigest()
            entry = {"sha256": digest, "fetched_at": now.isoformat()}
            if old_cursor.get(doc_id, {}).get("sha256") == digest:
                self.info["documents_unchanged"].append(doc_id)
                cursor[doc_id] = entry
                continue
            doc = resp.json()
            vulns = doc.get("Vulnerability")
            if not isinstance(vulns, list):
                raise ValueError(f"MSRC {doc_id} has no 'Vulnerability' list; format changed?")
            released = parse_ts(u.get("InitialReleaseDate")) or now
            if self.conn is None:
                raise RuntimeError("fetch() needs the database connection that run() sets")
            # only the third-party CVEs this document names (Neon Free: 5 GB data out per month)
            known = db.lookup(self.conn, [f"cve:{str(v.get('CVE') or '').strip().upper()}" for v in vulns
                                          if cna(v) != MICROSOFT_CNA], self.name)
            products = {p["ProductID"]: p.get("Value", "") for p in (doc.get("ProductTree") or {}).get("FullProductName") or []}

            ms_cves: list[str] = []
            counts = {"microsoft": 0, "third_party": 0, "critical": 0, "exploited": 0}
            worst: float | None = None
            for v in vulns:
                cve = str(v.get("CVE") or "").strip().upper()
                if not cve.startswith("CVE-"):
                    continue
                own = cna(v) == MICROSOFT_CNA
                if own:
                    counts["microsoft"] += 1
                    counts["exploited"] += is_exploited(v)
                    ms_cves.append(cve)
                    counts["critical"] += (ms_severity(v) or "").lower() == "critical"
                    score = max_cvss(v)
                    if score is not None and (worst is None or score > worst):
                        worst = score
                else:
                    counts["third_party"] += 1
                    k = known.get(f"cve:{cve}")
                    if k is None:
                        self.info["third_party_not_stored"] += 1
                        continue
                    if k.has_source and not is_exploited(v):  # linked before; only news would be "exploited"
                        self.info["third_party_already_linked"] += 1
                        continue
                yield {"kind": "cve", "doc": doc_id, "released": released, "own": own, "vuln": v,
                       "products": products}
            yield {"kind": "release", "doc": doc_id, "released": released, "title": u.get("DocumentTitle") or doc_id,
                   "cves": sorted(ms_cves), "counts": counts, "worst": worst}
            cursor[doc_id] = entry
        self.new_cursor = cursor

    # -- conversion --------------------------------------------------------------
    def convert(self, raw: dict[str, Any]) -> Item | None:
        fetched_at = datetime.now(timezone.utc)
        if raw["kind"] == "release":
            return self._release_item(raw, fetched_at)
        v, doc_id = raw["vuln"], raw["doc"]
        cve = str(v["CVE"]).strip().upper()
        exploited = is_exploited(v)
        rating = ms_severity(v)
        extra: dict[str, Any] = {"msrc_release": doc_id}
        if exploited:
            extra["msrc_exploited"] = True   # Microsoft's own evidence: a KEV removal leaves it exploited
        if rating:
            extra["msrc_severity"] = rating
        source = SourceRef(source=self.name, url=CVE_PAGE.format(cve=cve), fetched_at=fetched_at)
        base = dict(
            id=item_id(cve=cve),
            type=ItemType.EXPLOITED_VULNERABILITY if exploited else ItemType.VULNERABILITY,
            identifiers=[cve], exploited=exploited, sources=[source], extra=extra,
        )
        if not raw["own"]:
            # third-party: link and release month only; never text, score or a new item
            return Item(**base, title="", published_at=_NOT_A_DATE)
        score = max_cvss(v)
        descriptions = [plain(d) for d in _notes(v, 2)]
        family = [f.strip() for f in _notes(v, 7) if f.strip()]
        return Item(
            **base,
            title=plain((v.get("Title") or {}).get("Value")) or f"{cve} (Microsoft)",
            summary=next((d for d in descriptions if d), ""),
            published_at=first_published(v, raw["released"]),
            severity_score=score,
            severity_label=severity_label_for(score),
            severity_origin=SeverityOrigin.VENDOR if score is not None else None,
            vendors=["Microsoft"],
            products=family,
        )

    def _release_item(self, raw: dict[str, Any], fetched_at: datetime) -> Item:
        c, doc_id = raw["counts"], raw["doc"]
        name = str(raw["title"]).replace("Security Updates", "security updates").strip()
        summary = (
            f"{c['microsoft']} Microsoft {'fix' if c['microsoft'] == 1 else 'fixes'}: "
            f"{c['critical']} rated critical by Microsoft, {c['exploited']} already exploited. "
            f"Also {c['third_party']} fixes for third-party components (Azure Linux, Edge and others)."
        )
        score = raw["worst"]
        return Item(
            id=item_id(advisory=f"MSRC-{doc_id}"),
            type=ItemType.PATCH,
            title=f"Microsoft {name}",
            summary=summary,
            identifiers=raw["cves"],
            published_at=raw["released"],
            severity_score=score,
            severity_label=severity_label_for(score),
            severity_origin=SeverityOrigin.VENDOR if score is not None else None,
            exploited=c["exploited"] > 0,
            vendors=["Microsoft"],
            sources=[SourceRef(source=self.name, url=RELEASE_PAGE.format(doc=doc_id), fetched_at=fetched_at)],
            extra={"msrc_counts": c},
        )
