"""RSS and JSON feeds (Stage 5): selection, order, links, and hostile source text."""
import json
import xml.etree.ElementTree as ET  # nosec B405 # parsing our own test output
from datetime import datetime, timezone

import pytest

from threatlens import feeds

NOW = datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc)
BASE = "https://owner.github.io/threatlens/"


def card(n, *, published="2026-11-26T10:00:00Z", sev="high", exploited=False, since=None, **kw):
    c = {"id": f"cve:CVE-2026-{n:05d}", "type": "vulnerability", "title": f"Flaw {n}", "ids": [f"CVE-2026-{n:05d}"],
         "published": published, "changed": published, "note": None, "sev": sev, "score": 7.5,
         "exploited": exploited, "epss": 0.42, "vendors": ["Acme"], "products": ["Widget"], "platforms": [],
         "categories": ["Injection"], "sources": ["nvd"], "month": published[:7]}
    if since:
        c["exploited_since"] = since
    c.update(kw)
    return c


@pytest.mark.parametrize("value, expected", [
    ("https://owner.github.io/threatlens", BASE), (BASE, BASE), ("https://example.org", "https://example.org/"),
    ("", None), ("http://example.org", None), ("javascript:alert(1)", None), ("https://x.org/a b", None),
    ("https://x.org/?q=1", None), ("https://x.org/#frag", None), ("https://user@x.org/", None),
])
def test_site_url(value, expected):
    assert feeds.site_url({"THREATLENS_SITE_URL": value}) == expected


def test_main_feed_is_newest_published_first_and_capped():
    cards = [card(i, published=f"2026-11-{1 + i % 27:02d}T00:00:00Z") for i in range(300)]
    rows = feeds.select(cards, critical=False)
    assert len(rows) == feeds.MAX_ITEMS
    assert [r[0] for r in rows] == sorted((r[0] for r in rows), reverse=True)


def test_critical_feed_counts_an_old_cve_from_its_kev_date():
    old = card(1, published="2021-01-01T00:00:00Z", exploited=True, since="2026-11-27")
    new = card(2, published="2026-11-26T00:00:00Z", sev="critical")
    plain = card(3, published="2026-11-27T07:00:00Z", sev="medium")
    rows = feeds.select([plain, new, old], critical=True)
    assert [c["id"] for _, c in rows] == [old["id"], new["id"]]


def test_rss_and_json_feed_with_links(tmp_path):
    got = feeds.write(tmp_path, [card(1, published="2026-11-26T10:00:00Z"), card(2, published="2026-11-25T10:00:00Z", sev="critical")], NOW, env={"THREATLENS_SITE_URL": BASE})
    assert got == {"feed": 2, "critical": 1}
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(feeds.FILES)
    ch = ET.parse(tmp_path / "feed.xml").getroot().find("channel")
    item = ch.find("item")
    assert item.find("link").text == BASE + "#item=cve%3ACVE-2026-00001"
    assert item.find("guid").text == "cve:CVE-2026-00001" and item.find("guid").get("isPermaLink") == "false"
    assert item.find("pubDate").text == "Thu, 26 Nov 2026 10:00:00 GMT"
    doc = json.loads((tmp_path / "critical.json").read_text())
    assert doc["version"] == "https://jsonfeed.org/version/1.1" and doc["feed_url"] == BASE + "data/critical.json"
    assert doc["items"][0]["url"].startswith(BASE) and "EPSS 42 %" in doc["items"][0]["content_text"]


def test_without_site_url_entries_have_no_link(tmp_path):
    feeds.write(tmp_path, [card(1)], NOW, env={})
    assert ET.parse(tmp_path / "feed.xml").getroot().find("channel/item/link") is None
    doc = json.loads((tmp_path / "feed.json").read_text())
    assert "url" not in doc["items"][0] and "home_page_url" not in doc


def test_hostile_source_text_stays_text(tmp_path):
    evil = card(1, title='<script>alert(1)</script> & <img src=x onerror=alert(2)> <= 1.2 \x00\x1b end',
                vendors=['<b onmouseover="x()">Evil</b>'], categories=["</category><x>"],
                id="cve:CVE-2026-00001")
    feeds.write(tmp_path, [evil], NOW, env={"THREATLENS_SITE_URL": BASE})
    raw = (tmp_path / "feed.xml").read_text()
    it = ET.fromstring(raw.encode()).find("channel/item")           # still well-formed XML
    title = it.find("title").text
    assert "<script" not in title and "<img" not in title and "<= 1.2" in title and "\x00" not in title
    desc = it.find("description").text                              # what a reader renders as HTML
    assert "<b " not in desc and "&lt;b onmouseover" in desc and desc.count("<br>") >= 1
    assert "<script" not in raw and "<img" not in raw and "<x>" not in raw
    item = json.loads((tmp_path / "feed.json").read_text())["items"][0]
    assert "<script" not in item["title"] and "\x1b" not in item["title"]


def test_export_writes_the_feeds(conn, tmp_path):
    from threatlens import db
    from threatlens.publish import export
    from tests.test_publish import NOW as PNOW, cve
    db.upsert_items(conn, [cve(1, PNOW)], now=PNOW)
    export(conn, tmp_path, now=PNOW)
    assert all((tmp_path / f).is_file() for f in feeds.FILES)
