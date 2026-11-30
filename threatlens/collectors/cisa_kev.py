"""CISA Known Exploited Vulnerabilities (KEV) collector — issue #4.

Source:   https://www.cisa.gov/known-exploited-vulnerabilities-catalog
Feed:     one JSON file with the whole catalogue (~1.9 MB, ~1,800 entries in
          November 2026), updated a few times a week.
Licence:  CC0 1.0 (https://www.cisa.gov/sites/default/files/licenses/kev/license.txt).
Limits:   none published. The server sends ETag / Last-Modified, so every run
          asks conditionally and does nothing on 304.

Every run reads the full catalogue, so `since` is ignored and nothing can be
missed (G1 requires 100 % KEV coverage). Each entry becomes an
exploited_vulnerability item keyed by its CVE id, which is the same item that
the CVE Program, NVD and EPSS collectors will enrich later. KEV sets no
severity score, so an NVD score is never overwritten.

Removals (Stage 2 step 8): after a full read, stored KEV items missing from the catalogue are
no longer exploited (unless Microsoft says so too), with a visible note. A guard refuses
removals that look like a broken feed rather than CISA's rare, one-at-a-time removals.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any, Iterable

from .. import db
from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Removal guard: CISA removes entries rarely and one at a time (a handful a year).
MAX_REMOVALS = 10        # more in one run -> refuse and warn
MIN_SHARE = 0.95         # catalogue smaller than 95 % of the stored KEV items -> refuse and warn
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
_BOILERPLATE_LINK_PREFIXES = (
    "https://www.cisa.gov/news-events/directives/",  # BOD text repeated on every recent entry
)


def _references(notes: str) -> list[str]:
    """KEV `notes` is a '; '-separated string of URLs, some prefixed with a label ('BOD 26-04: https://…')."""
    refs: list[str] = []
    for part in notes.split(";"):
        part = part.strip()
        if not part:
            continue
        url = part[part.find("http"):] if "http" in part else ""
        if url and not url.startswith(_BOILERPLATE_LINK_PREFIXES) and url not in refs:
            refs.append(url)
    return refs


@register
class CisaKevCollector(Collector):
    name = "cisa_kev"
    interval_minutes = 30
    initial_lookback = None  # the whole catalogue, every run

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        resp = self.conditional_get(FEED_URL)
        if resp is None:  # 304: catalogue unchanged since the last successful run
            return
        doc = resp.json()
        entries = doc.get("vulnerabilities") if isinstance(doc, dict) else None
        if not isinstance(entries, list):
            raise ValueError("KEV feed has no 'vulnerabilities' list; format changed?")
        if isinstance(doc.get("count"), int) and doc["count"] != len(entries):
            raise ValueError(f"KEV feed count={doc['count']} but {len(entries)} entries were received")
        self.catalog_ids = {item_id(cve=str(e["cveID"]).strip()) for e in entries
                            if isinstance(e, dict) and e.get("cveID")}
        yield from entries

    def finish(self, conn: Any, report: Any, now: datetime) -> None:
        super().finish(conn, report, now)
        catalog, self.catalog_ids = self.catalog_ids, None
        if not catalog:          # 304 (nothing read) or an empty list: never a reason to remove anything
            return
        stored = db.stored_kev_ids(conn)
        gone = stored - catalog
        if not gone:
            return
        if len(catalog) < MIN_SHARE * len(stored) or len(gone) > MAX_REMOVALS:
            report.warn(f"KEV removals refused: {len(gone)} stored KEV items missing from a catalogue of "
                        f"{len(catalog)}; looks like a broken feed, not CISA removals")
            return
        for id_ in db.mark_kev_removed(conn, gone, now=now):
            report.kev_removed += 1
            report.changes.append(f"{id_}: removed from CISA KEV")

    def convert(self, raw: dict[str, Any]) -> Item | None:
        cve = str(raw["cveID"]).strip()
        added = date.fromisoformat(raw["dateAdded"])
        fetched_at = datetime.now(timezone.utc)
        product = str(raw.get("product", "")).strip()
        vendor = str(raw.get("vendorProject", "")).strip()
        extra: dict[str, Any] = {
            "kev_due_date": raw.get("dueDate") or None,
            "kev_ransomware": str(raw.get("knownRansomwareCampaignUse", "")).lower() == "known",
            "kev_forensic_triage": str(raw.get("forensicTriage", "")).lower() == "yes",
        }
        if raw.get("cwes"):
            extra["cwes"] = list(raw["cwes"])
        refs = _references(str(raw.get("notes", "")))
        if refs:
            extra["kev_references"] = refs
        return Item(
            id=item_id(cve=cve),
            type=ItemType.EXPLOITED_VULNERABILITY,
            title=str(raw.get("vulnerabilityName", "")).strip() or f"{cve} (CISA KEV)",
            summary=str(raw.get("shortDescription", "")).strip(),
            identifiers=[cve],
            published_at=datetime(added.year, added.month, added.day, tzinfo=timezone.utc),
            exploited=True,
            exploited_since=added,
            vendors=[vendor] if vendor else [],
            # "Multiple Products" is a placeholder, not a product
            products=[product] if product and not product.lower().startswith("multiple") else [],
            sources=[SourceRef(source=self.name, url=f"{CATALOG_URL}?search_api_fulltext={cve}", fetched_at=fetched_at)],
            extra=extra,
        )
