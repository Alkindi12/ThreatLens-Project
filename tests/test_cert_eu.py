"""CERT-EU advisories (RSS): every advisory an item (D3), CVE ids from the page read once, CET dates."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import _MODULES, load_all
from threatlens.collectors.cert_eu import CertEuCollector, cves, feed_date, number_of
from threatlens.model import Item, ItemType, SeverityLabel, SourceRef, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 25, 8, 0, tzinfo=timezone.utc)
NGINX_CVES = ["CVE-2026-113425", "CVE-2026-121810", "CVE-2026-123007", "CVE-2026-123633", "CVE-2026-123634"]


class Site:
    def __init__(self, feed: bytes | None = None, pages: dict | None = None):
        self.feed = feed if feed is not None else (FIX / "cert_eu_rss_sample.xml").read_bytes()
        self.pages = pages if pages is not None else {"2026-022": (FIX / "cert_eu_2026-022_sample.html").read_text()}
        self.page_requests: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("security-advisories-rss"):
            return httpx.Response(200, content=self.feed)
        number = path.rstrip("/").rsplit("/", 1)[-1]
        self.page_requests.append(number)
        body = self.pages.get(number)
        return httpx.Response(200, text=body) if isinstance(body, str) else httpx.Response(body or 404)


def collector(site: Site) -> CertEuCollector:
    return CertEuCollector(http=httpx.Client(transport=httpx.MockTransport(site)))


def cve_item(cve: str) -> Item:
    return Item(id=item_id(cve=cve), type=ItemType.VULNERABILITY, title=f"{cve} in NGINX", identifiers=[cve],
                published_at=T0 - timedelta(days=8), sources=[SourceRef(source="nvd", url="https://nvd.nist.gov/x", fetched_at=T0)])


def stored(conn, iid):
    row = conn.execute("SELECT * FROM items WHERE id = %s", (iid,)).fetchone()
    return db._row_to_item(row) if row else None


def test_helpers():
    assert feed_date("Wed, 18 Nov 2026 18:30:42 CET") == datetime(2026, 11, 18, 17, 30, 42, tzinfo=timezone.utc)
    assert feed_date("Fri, 23 Oct 2026 16:36:26 CEST") == datetime(2026, 10, 23, 14, 36, 26, tzinfo=timezone.utc)
    assert feed_date("Fri, 23 Oct 2026 16:36:26 GMT") == datetime(2026, 10, 23, 16, 36, 26, tzinfo=timezone.utc)
    assert feed_date("later") is None
    assert number_of("https://cert.europa.eu/publications/security-advisories/2026-022/") == "2026-022"
    for bad in ("http://cert.europa.eu/publications/security-advisories/2026-022/", "https://evil.example/publications/security-advisories/2026-022/",
                "https://cert.europa.eu/publications/threat-intelligence/2026-022/", "https://cert.europa.eu/publications/security-advisories/x/",
                "http://[::1"):
        assert number_of(bad) is None, bad
    assert cves("CVE-2026-1234 cve-2026-1234 XCVE-2026-9") == ["CVE-2026-1234"]
    assert item_id(advisory="CERT-EU-2026-022") == "advisory:CERT-EU-2026-022"
    assert "cert_eu" in load_all() and _MODULES.index("cert_eu") < _MODULES.index("news")


def test_every_advisory_is_an_item_and_page_cves_link(conn):
    db.upsert_items(conn, [cve_item(NGINX_CVES[0]), cve_item(NGINX_CVES[4])], now=T0)
    site = Site()
    report = collector(site).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    assert report.info["advisories"] == 10 and report.added == 10, "D3: all ten advisories become items"
    assert report.info["cves_linked"] == 2
    assert len(site.page_requests) == 10 and report.info["pages_missing"] == [n for n in site.page_requests if n != "2026-022"]

    it = stored(conn, item_id(advisory="CERT-EU-2026-022"))
    assert it.type == ItemType.PATCH and it.title == "CERT-EU: Critical vulnerabilities in Nginx"
    assert it.identifiers[0] == "CERT-EU-2026-022" and sorted(it.identifiers[1:]) == NGINX_CVES
    assert it.severity_label == SeverityLabel.UNRATED
    assert it.published_at == datetime(2026, 11, 18, 17, 30, 42, tzinfo=timezone.utc)
    assert it.summary.startswith("On 18 November 2026, F5 published") and it.extra["licence"] == "CC BY 4.0"
    assert it.sources[0].url == "https://cert.europa.eu/publications/security-advisories/2026-022/"
    java = stored(conn, item_id(advisory="CERT-EU-2026-021"))
    assert "CVE-2026-114938" in java.identifiers, "CVE ids in the feed text count too"

    cve = stored(conn, f"cve:{NGINX_CVES[0]}")
    assert cve.title == f"{NGINX_CVES[0]} in NGINX" and cve.published_at == T0 - timedelta(days=8)
    assert cve.extra["cert_eu_advisory"] == "2026-022" and any(s.source == "cert_eu" for s in cve.sources)
    assert stored(conn, f"cve:{NGINX_CVES[1]}") is None, "never creates CVE items"


def test_read_pages_are_remembered(conn):
    site = Site()
    assert collector(site).run(conn, now=T0, force=True).status == "ok"
    first = len(site.page_requests)
    again = collector(site).run(conn, now=T0 + timedelta(hours=1), force=True)
    assert again.status == "ok" and again.updated == 0 and again.added == 0
    assert len(site.page_requests) - first == 9, "only the pages that failed before are tried again"
    state = db.get_source_state(conn, "cert_eu")
    assert list(state["cursor"]["page_cves"]) == ["2026-022"]


def test_hostile_or_broken_items_are_dropped(conn):
    feed = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>
<item><title>2026-099: Evil host</title><link>https://evil.example/publications/security-advisories/2026-099/</link>
<description>CVE-2026-1111</description><pubDate>Wed, 18 Nov 2026 18:30:42 CET</pubDate></item>
<item><title>2026-098: No date</title><link>https://cert.europa.eu/publications/security-advisories/2026-098/</link>
<description>x</description><pubDate>soon</pubDate></item>
<item><title>2026-097: &lt;b&gt;Bold&lt;/b&gt; claim</title><link>https://cert.europa.eu/publications/security-advisories/2026-097/</link>
<description>&lt;script&gt;x&lt;/script&gt;Text</description><pubDate>Wed, 18 Nov 2026 18:30:42 CET</pubDate></item>
</channel></rss>"""
    report = collector(Site(feed, pages={"2026-097": "<p>CVE-2026-2222</p>"})).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    ids = [r["id"] for r in conn.execute("SELECT id FROM items")]
    assert ids == [item_id(advisory="CERT-EU-2026-097")]
    it = stored(conn, ids[0])
    assert it.title == "CERT-EU: Bold claim" and "<" not in it.summary and it.identifiers[-1] == "CVE-2026-2222"


def test_fetch_needs_the_connection():
    with pytest.raises(RuntimeError):
        list(CertEuCollector().fetch(None))
