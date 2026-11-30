"""NVD collector (API 2.0) — issue #7. The second severity source.

Source:   https://services.nvd.nist.gov/rest/json/cves/2.0
Terms:    https://nvd.nist.gov/developers/terms-of-use — free use, "This product
          uses the NVD API but is not endorsed or certified by the NVD".
Limits:   5 requests / 30 s anonymous, 50 / 30 s with an API key (`apiKey`
          header, from the NVD_API_KEY environment variable, never logged).
          NVD answers a limit hit with 403, so 403 is retried here. NVD asks
          clients to pause between pages; see `pause_seconds()`.
Queries:  a date window of at most 120 days (pubStartDate/pubEndDate for the
          first run, lastModStartDate/lastModEndDate afterwards), pages of
          2,000 records by startIndex.

What NVD adds to a CVE that the CVE Program already delivered: its own CVSS
analysis (metrics with type "Primary", source nvd@nist.gov; the "Secondary"
copies of the vendor score are ignored because they came in with step 6),
the analysis status, CWEs and the CPE configurations. Severity origin is
`nvd`, so the merge rule keeps a vendor score when one exists and fills
unrated items otherwise. Vendor and product names from CPE are machine names
("microsoft"), so they go to `extra` for the tagging rules, not into
`vendors`/`products`.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from .. import http
from ..model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id, severity_label_for
from . import register
from .base import Collector
from .cve_program import _title_from_description, parse_ts

log = logging.getLogger(__name__)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve}"
KEY_ENV = "NVD_API_KEY"
MAX_WINDOW = timedelta(days=120)
PAGE_SIZE = 2000
_METRIC_ORDER = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
_RETRY_ON = http.RETRY_STATUS | {403}
MAX_CPE = 20


def api_key() -> str | None:
    return os.environ.get(KEY_ENV) or None


def pause_seconds(has_key: bool) -> float:
    """NVD's guidance: sleep several seconds between requests; the limit is 10× higher with a key."""
    return 0.7 if has_key else 6.5


def fmt(dt: datetime) -> str:
    """NVD wants ISO-8601 with milliseconds and an explicit offset."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def windows(start: datetime, end: datetime, size: timedelta = MAX_WINDOW) -> Iterable[tuple[datetime, datetime]]:
    """Split [start, end] into chunks NVD accepts (max 120 days)."""
    cur = start
    while cur < end:
        nxt = min(cur + size, end)
        yield cur, nxt
        cur = nxt


def _primary_cvss(cve: dict[str, Any]) -> tuple[float | None, str | None, str | None, str | None]:
    """(score, label, version, vector) from NVD's own ("Primary") metrics, best version first."""
    metrics = cve.get("metrics") or {}
    for key in _METRIC_ORDER:
        for m in metrics.get(key) or []:
            if m.get("type") != "Primary":
                continue
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            if not isinstance(score, (int, float)):
                continue
            sev = str(data.get("baseSeverity") or m.get("baseSeverity") or "").lower()
            label = sev if sev in {s.value for s in SeverityLabel} else None
            return float(score), label, str(data.get("version") or key[-2:]), data.get("vectorString")
    return None, None, None, None


def _cpe_names(cve: dict[str, Any]) -> tuple[list[str], list[str]]:
    vendors: list[str] = []
    products: list[str] = []
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable", True):
                    continue
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) < 5 or parts[0] != "cpe":
                    continue
                vendor, product = parts[3], parts[4]
                if vendor and vendor not in vendors and vendor != "*":
                    vendors.append(vendor)
                if product and product not in products and product != "*":
                    products.append(product)
    return vendors[:MAX_CPE], products[:MAX_CPE]


@register
class NvdCollector(Collector):
    name = "nvd"
    interval_minutes = 30
    initial_lookback = timedelta(days=365)

    def __init__(self, http=None, *, sleep: Callable[[float], None] = time.sleep) -> None:
        super().__init__(http)
        self._sleep = sleep

    # -- fetch ----------------------------------------------------------------
    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        first_run = self.state.get("last_success_at") is None
        if since is None or first_run or (now - since) > MAX_WINDOW:
            start = now - (self.lookback() or timedelta(days=365))
            log.info("%s: first-run mode, CVEs published since %s", self.name, start.date())
            yield from self._query("pubStartDate", "pubEndDate", start, now)
        else:
            yield from self._query("lastModStartDate", "lastModEndDate", since, now)

    def _query(self, start_key: str, end_key: str, start: datetime, end: datetime) -> Iterable[dict[str, Any]]:
        key = api_key()
        headers = {"apiKey": key} if key else {}
        pause = pause_seconds(bool(key))
        first = True
        for w_start, w_end in windows(start, end):
            index = 0
            while True:
                if not first:
                    self._sleep(pause)
                first = False
                resp = http.get(API_URL, client=self.http, headers=headers, retry_on=_RETRY_ON, attempts=4, base_delay=6.0,
                                params={start_key: fmt(w_start), end_key: fmt(w_end), "resultsPerPage": PAGE_SIZE, "startIndex": index})
                doc = resp.json()
                vulns = doc.get("vulnerabilities")
                if not isinstance(vulns, list):
                    raise ValueError("NVD response has no 'vulnerabilities' list; format changed?")
                total = int(doc.get("totalResults") or 0)
                if index == 0:
                    log.info("%s: %d records between %s and %s", self.name, total, w_start.date(), w_end.date())
                for v in vulns:
                    if isinstance(v, dict) and isinstance(v.get("cve"), dict):
                        yield v["cve"]
                index += len(vulns)
                if not vulns or index >= total:
                    break

    # -- convert --------------------------------------------------------------
    def convert(self, raw: dict[str, Any]) -> Item | None:
        cve = str(raw["id"]).strip().upper()
        status = str(raw.get("vulnStatus") or "")
        if status.lower() == "rejected":
            self.rejected.add(item_id(cve=cve))   # a stored copy is flagged and hidden (step 8)
            return None
        published = parse_ts(raw.get("published"))
        if published is None:
            return None
        description = next((" ".join(d["value"].split()) for d in raw.get("descriptions") or []
                            if str(d.get("lang", "")).lower().startswith("en") and d.get("value")), "")
        score, label, version, vector = _primary_cvss(raw)
        cpe_vendors, cpe_products = _cpe_names(raw)

        extra: dict[str, Any] = {"nvd_status": status}
        cwes = list(dict.fromkeys(d["value"] for w in raw.get("weaknesses") or [] for d in w.get("description") or []
                                  if str(d.get("value", "")).startswith("CWE-")))
        if cwes:
            extra["cwes"] = cwes
        if cpe_vendors:
            extra["cpe_vendors"] = cpe_vendors
        if cpe_products:
            extra["cpe_products"] = cpe_products
        if vector:
            extra["nvd_cvss_vector"] = vector
            extra["nvd_cvss_version"] = version

        return Item(
            id=item_id(cve=cve),
            type=ItemType.VULNERABILITY,
            title=_title_from_description(description, cve),  # rank 'nvd': only fills an empty title
            summary=description,
            identifiers=[cve],
            published_at=published,
            source_updated_at=parse_ts(raw.get("lastModified")),
            severity_score=score,
            severity_label=SeverityLabel(label) if label else severity_label_for(score),
            severity_origin=SeverityOrigin.NVD if score is not None else None,
            sources=[SourceRef(source=self.name, url=DETAIL_URL.format(cve=cve), fetched_at=datetime.now(timezone.utc))],
            extra=extra,
        )
