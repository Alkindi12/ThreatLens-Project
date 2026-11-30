"""Cisco advisories (RSS): parsing the real feed sample, featured rule D1, CVE linking, hostile input."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import _MODULES, load_all
from threatlens.collectors.cisco import CiscoCollector, advisory_id, cves, feed_date, rating
from threatlens.model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 25, 8, 0, tzinfo=timezone.utc)
NGINX, PHP, VCS = "cisco-sa-nginx-nov-2026-e8jska2s", "cisco-sa-phpaftershell-nov-2026-kT9pL4Xe", "cisco-sa-vcs-static-cred-hr7EWZ8t"
INFO, ISE = "cisco-sa-emudhra-info-ScS22A1r", "cisco-sa-ise-auth-bypass-1-MxcTNgwx"


def sample() -> bytes:
    return (FIX / "cisco_rss_sample.xml").read_bytes()


class Feed:
    def __init__(self, body: bytes | None = None, status: int = 200):
        self.body, self.status, self.headers_seen = body if body is not None else sample(), status, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.headers_seen.append(dict(request.headers))
        if self.status != 200:
            return httpx.Response(self.status)
        return httpx.Response(200, content=self.body, headers={"ETag": '"v1"'})


def collector(feed: Feed) -> CiscoCollector:
    return CiscoCollector(http=httpx.Client(transport=httpx.MockTransport(feed)))


def cve_item(cve: str) -> Item:
    return Item(id=item_id(cve=cve), type=ItemType.VULNERABILITY, title=f"{cve} in nginx", identifiers=[cve],
                published_at=T0 - timedelta(days=3), severity_score=9.8, severity_label=SeverityLabel.CRITICAL,
                severity_origin=SeverityOrigin.NVD,
                sources=[SourceRef(source="cve_program", url=f"https://www.cve.org/CVERecord?id={cve}", fetched_at=T0)])


def stored(conn, iid):
    row = conn.execute("SELECT * FROM items WHERE id = %s", (iid,)).fetchone()
    return db._row_to_item(row) if row else None


def test_helpers():
    assert advisory_id(f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{VCS}?vs_f=x%26vs_k=1") == VCS
    assert advisory_id(f"http://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/{VCS}/") == VCS
    for bad in (f"https://evil.example/CiscoSecurityAdvisory/{VCS}", "javascript:alert(1)", "https://sec.cloudapps.cisco.com/x/../etc",
                "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-<script>", "", "http://[::1"):
        assert advisory_id(bad) is None, bad
    assert feed_date("2026-11-24 22:15:16.0") == datetime(2026, 11, 24, 22, 15, 16, tzinfo=timezone.utc)
    assert feed_date("2026-11-24 22:15:16") == datetime(2026, 11, 24, 22, 15, 16, tzinfo=timezone.utc)
    assert feed_date("Tue, 24 Nov 2026 22:15:16 GMT") == datetime(2026, 11, 24, 22, 15, 16, tzinfo=timezone.utc)
    assert feed_date("soon") is None and feed_date(None) is None
    assert rating("text Security Impact Rating: Critical CVE: CVE-2026-1") == "critical"
    assert rating("no rating") is None
    assert cves("CVE-2026-1234, cve-2026-1234 and CVE-2026-55555 not XCVE-2026-9999") == ["CVE-2026-1234", "CVE-2026-55555"]
    assert item_id(advisory=VCS) == "advisory:CISCO-SA-VCS-STATIC-CRED-HR7EWZ8T"
    with pytest.raises(ValueError):
        item_id(advisory="cisco-sa-x")


def test_registered_after_red_hat():
    assert "cisco" in load_all() and _MODULES.index("redhat") < _MODULES.index("cisco") < _MODULES.index("news")


def test_real_sample_featured_rule_and_links(conn):
    nginx_cves = ["CVE-2026-113425", "CVE-2026-121810"]
    db.upsert_items(conn, [cve_item(c) for c in [*nginx_cves, "CVE-2026-20183"]], now=T0)
    report = collector(Feed()).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    assert report.info["advisories"] == 5 and report.info["featured"] == 3
    assert report.info["cves_linked"] == 3

    ids = {r["id"] for r in conn.execute("SELECT id FROM items WHERE id LIKE 'advisory:%%'")}
    assert ids == {item_id(advisory=s) for s in (NGINX, PHP, VCS)}, "D1: only Critical and High become items"

    vcs = stored(conn, item_id(advisory=VCS))
    assert vcs.type == ItemType.PATCH and vcs.title == "Cisco Expressway Series Remote Code Execution Vulnerability"
    assert (vcs.severity_label, vcs.severity_score, vcs.severity_origin) == (SeverityLabel.CRITICAL, None, SeverityOrigin.VENDOR)
    assert vcs.identifiers == [VCS, "CVE-2026-76466"] and vcs.vendors == ["Cisco"]
    assert vcs.published_at == datetime(2026, 11, 23, 15, 51, 28, tzinfo=timezone.utc)
    assert "Security Impact Rating" not in vcs.summary and len(vcs.summary) <= 300
    assert vcs.sources[0].url == f"https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/{VCS}"
    nginx = stored(conn, item_id(advisory=NGINX))
    assert nginx.title.startswith("Cisco: Vulnerabilities in nginx"), "Cisco named once in every title"

    cve = stored(conn, "cve:CVE-2026-113425")
    assert cve.title == "CVE-2026-113425 in nginx" and cve.severity_score == 9.8, "never rewrites a CVE"
    assert cve.published_at == T0 - timedelta(days=3) and cve.extra["cisco_severity"] == "high"
    medium = stored(conn, "cve:CVE-2026-20183")
    assert medium.extra["cisco_severity"] == "medium" and any(s.source == "cisco" for s in medium.sources), \
        "Medium advisories still link their CVEs"
    assert stored(conn, "cve:CVE-2026-76466") is None, "never creates CVE items"


def test_second_run_is_quiet_and_conditional(conn):
    db.upsert_items(conn, [cve_item("CVE-2026-113425")], now=T0)
    feed = Feed()
    c = collector(feed)
    assert c.run(conn, now=T0, force=True).status == "ok"
    again = collector(feed).run(conn, now=T0 + timedelta(hours=1), force=True)
    assert again.status == "ok" and again.added == 0 and again.updated == 0
    assert again.info["cves_already_linked"] == 1
    assert feed.headers_seen[-1].get("if-none-match") == '"v1"'


def test_not_modified_feed(conn):
    report = collector(Feed(status=304)).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.not_modified and report.fetched == 0


def test_hostile_feed_items_are_dropped_or_cleaned(conn):
    body = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>
<item><title>&lt;img src=x onerror=alert(1)&gt;Evil</title><link>https://evil.example/CiscoSecurityAdvisory/cisco-sa-evil-1234</link>
<description>Security Impact Rating: Critical</description><pubDate>2026-11-24 10:00:00.0</pubDate></item>
<item><title>No date</title><link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-nodate-abcd</link>
<description>Security Impact Rating: Critical</description><pubDate>whenever</pubDate></item>
<item><title>Tag &lt;b&gt;soup&lt;/b&gt;</title><link>https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-soup-abcd</link>
<description>&lt;p&gt;Body&lt;/p&gt; Security Impact Rating: High CVE: CVE-2026-1111</description><pubDate>2026-11-24 10:00:00.0</pubDate></item>
</channel></rss>"""
    report = collector(Feed(body)).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    ids = [r["id"] for r in conn.execute("SELECT id FROM items")]
    assert ids == [item_id(advisory="cisco-sa-soup-abcd")], "foreign host and undated items are dropped"
    it = stored(conn, ids[0])
    assert "<" not in it.title and it.title == "Cisco: Tag soup" and it.summary == "Body"


def test_billion_laughs_is_refused(conn):
    bomb = b"""<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>
<rss version="2.0"><channel><item><title>&b;</title></item></channel></rss>"""
    report = collector(Feed(bomb)).run(conn, now=T0, force=True)
    assert report.status == "failed"


def test_fetch_needs_the_connection():
    with pytest.raises(RuntimeError):
        list(CiscoCollector().fetch(None))
