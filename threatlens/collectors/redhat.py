"""Red Hat Security Data collector — issue #9.

Source:   https://access.redhat.com/hydra/rest/securitydata/csaf.json
          ?after=YYYY-MM-DD&per_page=N&page=P  — advisories newest first:
          RHSA id, severity, released_on, CVEs, packages, resource_url (no title).
          resource_url = the full CSAF advisory (~850 KB) with title and summary.
          `after` compares dates only, so records are filtered by time here.
Licence:  CC BY 4.0 (https://access.redhat.com/security/data): credit Red Hat
          and link to the original; every item links to the Red Hat page.
Limits:   none published (the API docs site refuses automated readers). ~950
          advisories a month in 2026; one CVE can be in ~300 advisories.

Design decisions (2026-11-17):
- Only advisories rated Critical, or Important and fixing a CVE already marked
  exploited (KEV / MSRC), become feed items (type patch, advisory:RHSA-…);
  about 70 a month. Only those full documents are downloaded.
- Every advisory, featured or not, marks the CVEs it fixes that are already
  stored: Red Hat link + "fix available". Red Hat never overwrites a CVE's
  title or score and never creates CVE items.
- The per-CVE endpoint (cve.json) is not used in Stage 1.

Known gaps (Stage 1): a later revision of an old advisory is not re-read; a
CVE stored after its advisory was processed does not get the Red Hat link; an
advisory whose CVE joins KEV later is not promoted to a feed item.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .. import db, http
from ..model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id, severity_label_for
from . import register
from .base import Collector

LIST_URL = "https://access.redhat.com/hydra/rest/securitydata/csaf.json"
ADVISORY_PAGE = "https://access.redhat.com/errata/{rhsa}"
CVE_PAGE = "https://access.redhat.com/security/cve/{cve}"
# Static copy of the same CSAF document; tried when the API refuses (it answers 413 for very large advisories).
STATIC_URL = "https://security.access.redhat.com/data/csaf/v2/advisories/{year}/{name}.json"
PER_PAGE = 1000
MAX_PAGES = 100                       # 100,000 advisories: far beyond 12 months; a guard against loops
MAX_PRODUCTS = 10
TITLE_PREFIX = "Red Hat Security Advisory: "
_LABELS = {"critical": SeverityLabel.CRITICAL, "important": SeverityLabel.HIGH,
           "moderate": SeverityLabel.MEDIUM, "low": SeverityLabel.LOW}
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)  # never applied: later than any stored date


def parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cves(adv: dict[str, Any]) -> list[str]:
    return [c.strip().upper() for c in adv.get("CVEs") or [] if c and c.strip()]


def is_featured(adv: dict[str, Any], exploited: set[str]) -> bool:
    """Critical, or Important and fixing a CVE already marked exploited."""
    sev = str(adv.get("severity") or "").lower()
    if sev == "critical":
        return True
    return sev == "important" and any(f"cve:{c.upper()}" in exploited for c in adv.get("CVEs") or [])


def _product_names(tree: dict[str, Any]) -> list[str]:
    """CSAF product_tree: product_name branches ('Red Hat Satellite 6.19 for RHEL 9'), else product families."""
    names: dict[str, list[str]] = {"product_name": [], "product_family": []}

    def walk(node: dict[str, Any]) -> None:
        for b in node.get("branches") or []:
            if b.get("category") in names and b.get("name") and b["name"] not in names[b["category"]]:
                names[b["category"]].append(b["name"])
            walk(b)
    walk(tree or {})
    return (names["product_name"] or names["product_family"])[:MAX_PRODUCTS]


def _max_cvss(doc: dict[str, Any]) -> float | None:
    scores = [
        float(s[k]["baseScore"])
        for v in doc.get("vulnerabilities") or [] for s in v.get("scores") or []
        for k in ("cvss_v4", "cvss_v3") if isinstance(s.get(k), dict) and s[k].get("baseScore") is not None
    ]
    return max(scores) if scores else None


def _plain(text: str | None) -> str:
    return " ".join((text or "").split())


@register
class RedHatCollector(Collector):
    name = "redhat"
    interval_minutes = 60
    initial_lookback = timedelta(days=365)
    # Red Hat's list can show an advisory hours after its released_on time, so each run
    # looks back 3 days. Advisories already turned into items are remembered in the
    # source cursor, so their big documents are not downloaded again.
    overlap = timedelta(days=3)

    def pages(self, since: datetime) -> Iterable[list[dict[str, Any]]]:
        """Advisories released at or after `since`, newest first, one API page at a time."""
        after = (since - timedelta(days=1)).date().isoformat()  # the API compares dates only
        for page in range(1, MAX_PAGES + 1):
            rows = http.get(LIST_URL, client=self.http,
                            params={"after": after, "per_page": PER_PAGE, "page": page}).json()
            if not isinstance(rows, list):
                raise ValueError(f"Red Hat csaf.json returned {type(rows).__name__}, expected a list")
            yield [r for r in rows if parse_ts(r["released_on"]) >= since]
            if len(rows) < PER_PAGE:
                return
        raise RuntimeError(f"Red Hat list did not end within {MAX_PAGES} pages")

    def document(self, adv: dict[str, Any]) -> dict[str, Any] | None:
        """The full CSAF advisory from the API, else from the static files; None when neither serves it.

        Seen live: RHSA-2026:95872 (183 CVEs, 374 container images) gets 413 from the
        API and 404 from the static files. The item is then built from the list data.
        """
        rhsa = str(adv["RHSA"]).strip()
        prefix, _, number = rhsa.partition(":")
        urls = [adv.get("resource_url") or f"https://access.redhat.com/hydra/rest/securitydata/csaf/{rhsa}.json",
                STATIC_URL.format(year=prefix[-4:], name=f"{prefix.lower()}_{number}")]
        errors = []
        for url in urls:
            try:
                return http.get(url, client=self.http).json()
            except http.FetchError as exc:
                errors.append(str(exc))
        self.info.setdefault("documents_missing", []).append(rhsa)
        return None

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        since = since or datetime.now(timezone.utc) - (self.lookback() or timedelta(days=365))
        if self.conn is None:
            raise RuntimeError("fetch() needs the database connection that run() sets")
        seen: set[str] = set()
        not_stored: set[str] = set()
        done: dict[str, str] = dict((self.state.get("cursor") or {}).get("featured_done") or {})
        counts = {"advisories": 0, "featured": 0, "cves_linked": 0, "cves_already_linked": 0, "cves_not_stored": 0}
        for page in self.pages(since):
            # one small query per page: only the CVEs these advisories name
            known = db.lookup(self.conn, [f"cve:{c}" for a in page for c in _cves(a)], self.name)
            exploited = {i for i, k in known.items() if k.exploited}
            for adv in page:
                yield from self._advisory(adv, known, exploited, seen, not_stored, done, counts)
        counts["cves_not_stored"] = len(not_stored)  # distinct CVEs
        self.info.update(counts)
        keep_after = since - self.overlap  # forget what can no longer come back into the window
        self.new_cursor = {"featured_done": {k: v for k, v in done.items() if parse_ts(v) >= keep_after}}

    def _advisory(self, adv: dict[str, Any], known: dict[str, db.Stored], exploited: set[str], seen: set[str],
                  not_stored: set[str], done: dict[str, str], counts: dict[str, int]) -> Iterable[dict[str, Any]]:
        counts["advisories"] += 1
        cves = _cves(adv)
        for cve in cves:
            iid = f"cve:{cve}"
            if iid in seen:
                continue
            seen.add(iid)
            if iid not in known:
                not_stored.add(iid)
            elif known[iid].has_source:
                counts["cves_already_linked"] += 1   # linked by an earlier run: no write, no read of the row
            else:
                counts["cves_linked"] += 1
                yield {"kind": "cve", "cve": cve}
        if is_featured(adv, exploited):
            counts["featured"] += 1
            if adv["RHSA"] in done:
                counts["featured_already_done"] = counts.get("featured_already_done", 0) + 1
                return
            doc = self.document(adv)
            yield {"kind": "advisory", "summary": adv, "doc": doc, "cves": cves,
                   "exploited": any(f"cve:{c}" in exploited for c in cves)}
            if doc is not None:  # a missing document is tried again while it stays in the window
                done[adv["RHSA"]] = adv["released_on"]

    def convert(self, raw: dict[str, Any]) -> Item | None:
        fetched_at = datetime.now(timezone.utc)
        if raw["kind"] == "cve":
            cve = raw["cve"]
            return Item(
                id=item_id(cve=cve), type=ItemType.VULNERABILITY, title="", identifiers=[cve],
                published_at=_NOT_A_DATE, extra={"redhat_fix_available": True},
                sources=[SourceRef(source=self.name, url=CVE_PAGE.format(cve=cve), fetched_at=fetched_at)],
            )
        adv, doc = raw["summary"], raw["doc"] or {}
        rhsa = str(adv["RHSA"]).strip()
        sev = str(adv.get("severity") or "").lower()
        document = doc.get("document") or {}
        n = len(raw["cves"])
        title = (_plain(document.get("title")).removeprefix(TITLE_PREFIX)
                 or f"{sev.capitalize() or 'Security'} update {rhsa} fixing {n} {'CVE' if n == 1 else 'CVEs'}")
        notes = {k.get("category"): _plain(k.get("text")) for k in document.get("notes") or []}
        if not document:
            notes["summary"] = "The full advisory text was not available from Red Hat's API; see the Red Hat link."
        score = _max_cvss(doc)
        label = severity_label_for(score) if score is not None else _LABELS.get(sev, SeverityLabel.UNRATED)
        return Item(
            id=item_id(advisory=rhsa),
            type=ItemType.PATCH,
            title=title if title.startswith("Red Hat") else f"Red Hat: {title}",
            summary=notes.get("summary", ""),
            identifiers=[rhsa, *raw["cves"]],
            published_at=parse_ts(adv["released_on"]),
            severity_score=score,
            severity_label=label,
            severity_origin=SeverityOrigin.VENDOR if label != SeverityLabel.UNRATED else None,
            exploited=raw["exploited"],
            vendors=["Red Hat"],
            products=_product_names(doc.get("product_tree") or {}),
            sources=[SourceRef(source=self.name, url=ADVISORY_PAGE.format(rhsa=rhsa), fetched_at=fetched_at)],
            extra={"redhat_severity": sev} if sev else {},
        )
