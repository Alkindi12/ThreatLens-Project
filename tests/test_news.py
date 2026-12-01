"""News collectors: feed config and licences, parsing safety, excerpts, CVE ids, full runs, 304, age limit."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db, http
from threatlens.collectors import load_all
from threatlens.collectors.news import (
    COLLECTORS, EXCERPT_MAX, FEEDS, cve_ids, excerpt, parse_date, parse_feed,
)
from threatlens.model import item_id

FIX = Path(__file__).parent / "fixtures" / "news"
T0 = datetime(2026, 11, 17, 14, 0, tzinfo=timezone.utc)


def rss(items: str) -> bytes:
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>{items}</channel></rss>'.encode()


def item(title="Story", link="https://example.org/a", desc="Text", date="Tue, 17 Nov 2026 10:00:00 +0000") -> str:
    return f"<item><title>{title}</title><link>{link}</link><description>{desc}</description><pubDate>{date}</pubDate></item>"


class Feed:
    def __init__(self, body: bytes, etag='"e1"'):
        self.body, self.etag, self.requests = body, etag, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.etag and request.headers.get("If-None-Match") == self.etag:
            return httpx.Response(304)
        return httpx.Response(200, content=self.body, headers={"ETag": self.etag} if self.etag else {})


def collector(name: str, feed: Feed):
    return COLLECTORS[name](http=http.client(transport=httpx.MockTransport(feed)))  # the production client


@pytest.fixture(autouse=True)
def frozen_now(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return T0
    monkeypatch.setattr("threatlens.collectors.news.datetime", Clock)


def stored(conn, iid):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM items WHERE id = %s", (iid,))
        return cur.fetchone()


# -- configuration ---------------------------------------------------------------

def test_only_permitted_feeds_run():
    reg = load_all()
    assert {"ncsc", "cisa_news", "cisa_advisories"} <= set(reg)
    assert "bleepingcomputer" not in reg and "thehackernews" not in reg, "off until terms are cleared"
    assert list(reg)[-1] == "epss"
    for f in FEEDS:
        assert f.licence and (f.enabled or f.note), f.name


# -- helpers -------------------------------------------------------------------

def test_excerpt_is_short_and_cut_at_a_word():
    long = "word " * 200
    out = excerpt(long)
    assert len(out) <= EXCERPT_MAX and out.endswith("word…")
    assert excerpt("Short text [...]") == "Short text"
    assert excerpt("") == ""


def test_cve_ids_deduplicated_and_upper_case():
    assert cve_ids("Fix for cve-2026-1234 and CVE-2026-1234", "also CVE-2025-99999") == ["CVE-2026-1234", "CVE-2025-99999"]


def test_dates():
    assert parse_date("Mon, 19 Oct 2026 15:18:07 EDT") == datetime(2026, 10, 19, 19, 18, 7, tzinfo=timezone.utc)
    assert parse_date("Mon, 09 Nov 26 12:00:00 +0000") == datetime(2026, 11, 9, 12, tzinfo=timezone.utc)
    assert parse_date("not a date") is None and parse_date("") is None


@pytest.mark.parametrize("body, message", [
    (b'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"></feed>', "not an RSS"),
    (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><rss><channel>&b;</channel></rss>', "Entit"),
    (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss><channel>&x;</channel></rss>', "Entit"),
])
def test_parse_feed_refuses_bad_or_hostile_xml(body, message):
    with pytest.raises(Exception, match=message):
        parse_feed(body)


def test_parse_feed_refuses_huge_body(monkeypatch):
    monkeypatch.setattr("threatlens.collectors.news.MAX_FEED_BYTES", 10)
    with pytest.raises(ValueError, match="bytes"):
        parse_feed(rss(item()))


# -- real feeds (saved samples) ------------------------------------------------

def test_ncsc_run(conn):
    body = (FIX / "ncsc_all.xml").read_bytes()
    feed = Feed(body)
    report = collector("ncsc", feed).run(conn, now=T0)
    assert report.status == "ok", report.error
    assert report.info["items_in_feed"] == 20 and report.info["skipped_titles"] == 4, "4 announcements left out"
    assert report.added == 16
    row = stored(conn, item_id(url="https://www.ncsc.gov.uk/blogs/why-threat-hunting-should-matter-to-every-board"))
    assert row["type"] == "news" and row["title"] == "Why threat hunting should matter to every board"
    assert row["summary"].startswith("Monitoring alone cannot detect every threat.") and len(row["summary"]) <= EXCERPT_MAX
    assert row["severity_label"] == "unrated" and row["published_at"] == datetime(2026, 11, 17, 12, tzinfo=timezone.utc)
    assert row["extra"] == {"publisher": "NCSC (UK)", "licence": "Open Government Licence v3.0",
                            "licence_url": "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/"}
    assert feed.requests[0].headers["User-Agent"].startswith("ThreatLens")

    again = collector("ncsc", feed).run(conn, now=T0 + timedelta(hours=1))
    assert again.not_modified and again.fetched == 0 and feed.requests[-1].headers["If-None-Match"] == '"e1"'


def test_cisa_news_has_headline_and_link_only(conn):
    report = collector("cisa_news", Feed((FIX / "cisa_news.xml").read_bytes(), etag=None)).run(conn, now=T0)
    assert report.status == "ok" and report.added == 4 and report.info["skipped_titles"] == 6, "announcements left out"
    row = stored(conn, item_id(url="https://www.cisa.gov/news-events/news/cisa-fbi-and-partners-warn-organizations-safepay-ransomware-actors-targeting-multiple-critical"))
    assert row["title"].startswith("CISA, FBI and Partners Warn Organizations of SafePay") and row["summary"] == ""


def test_cisa_advisory_excerpt_skips_boilerplate_and_finds_cves(conn):
    report = collector("cisa_advisories", Feed((FIX / "cisa_advisories.xml").read_bytes(), etag=None)).run(conn, now=T0)
    assert report.status == "ok" and report.added == 3
    row = stored(conn, item_id(url="https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a"))
    assert row["summary"].startswith("This advisory details recent activity by the SafePay ransomware group.")
    assert "Advisory at a Glance" not in row["summary"] and len(row["summary"]) <= EXCERPT_MAX
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM items WHERE type = 'news' AND identifiers <> '{}'")
        assert cur.fetchone()["n"] >= 1, "CVE ids mentioned in an advisory become identifiers"


# -- behaviour on synthetic feeds ---------------------------------------------

def test_whole_feed_is_reread_and_unchanged_items_stay_unchanged(conn):
    feed = Feed(rss(item(date="Tue, 17 Nov 2026 12:00:00 +0000")), etag=None)
    collector("ncsc", feed).run(conn, now=T0)
    report = collector("ncsc", feed).run(conn, now=T0 + timedelta(hours=1))
    assert report.fetched == 1 and report.unchanged == 1 and report.updated == 0


def test_old_items_and_bad_items_are_skipped(conn):
    body = rss(item(title="Old report", link="https://example.org/old", date="Mon, 04 May 2020 12:00:00 +0000")
               + item(title="", link="https://example.org/no-title")
               + item(title="No link", link="javascript:alert(1)")
               + item(title="&lt;b&gt;Fresh&lt;/b&gt; &amp;amp; fine", link="https://example.org/new",
                      desc="&lt;p&gt;Body CVE-2026-0001&lt;/p&gt;"))
    report = collector("ncsc", Feed(body, etag=None)).run(conn, now=T0)
    assert report.status == "ok" and report.info["too_old"] == 1 and report.skipped_records == 2 and report.added == 1
    row = stored(conn, item_id(url="https://example.org/new"))
    assert row["title"] == "Fresh & fine" and row["summary"] == "Body CVE-2026-0001" and row["identifiers"] == ["CVE-2026-0001"]


def test_switched_off_feed_skips_promotions_when_enabled_later(conn):
    body = rss(item(title="Webinar: Close the gap", link="https://example.org/w")
               + item(title="Real story", link="https://example.org/r"))
    report = collector("thehackernews", Feed(body, etag=None)).run(conn, now=T0)
    assert report.info["skipped_titles"] == 1 and report.added == 1


def test_hostile_feed_fails_the_source_only(conn):
    bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><rss><channel>&b;</channel></rss>'
    report = collector("ncsc", Feed(bomb, etag=None)).run(conn, now=T0)
    assert report.status == "failed" and "Entit" in report.error


def test_announcements_are_left_out_warnings_kept(conn):
    report = collector("cisa_news", Feed((FIX / "cisa_news.xml").read_bytes(), etag=None)).run(conn, now=T0)
    assert report.status == "ok"
    with conn.cursor() as cur:
        cur.execute("SELECT title FROM items")
        titles = {r["title"] for r in cur.fetchall()}
    assert not any(t.startswith(("CISA Kicks Off", "CISA Launches", "CISA Hosts", "CISA Unveils")) for t in titles)
    assert any("Warn" in t for t in titles), "warnings stay"
    ncsc = collector("ncsc", Feed((FIX / "ncsc_all.xml").read_bytes(), etag=None)).run(conn, now=T0)
    assert ncsc.status == "ok"
    with conn.cursor() as cur:
        cur.execute("SELECT title FROM items WHERE sources->0->>'source' = 'ncsc'")
        titles = {r["title"] for r in cur.fetchall()}
    assert "Critical security issue affecting PHP" in titles
    assert not any(t.startswith(("Help the NCSC", "NCSC scheme", "Introducing")) for t in titles)


def test_cisa_ics_advisories_are_stored_as_advisories(conn):
    report = collector("cisa_ics", Feed((FIX / "cisa_ics.xml").read_bytes(), etag=None)).run(conn, now=T0)
    assert report.status == "ok" and report.added == 3
    row = stored(conn, item_id(url="https://www.cisa.gov/news-events/ics-advisories/icsa-26-328-03"))
    assert row["type"] == "patch" and row["title"] == "ICS advisory: Danfoss AK-SM 8xxA Series"
    assert row["summary"].startswith("Successful exploitation of this vulnerability could allow an attacker")
    assert len(row["summary"]) <= EXCERPT_MAX and "View CSAF" not in row["summary"]
    assert "CVE-2026-129713" in row["identifiers"]


def test_cert_fr_and_ncsc_nl_are_configured_but_off():
    reg = load_all()
    by = {f.name: f for f in FEEDS}
    for name in ("cert_fr", "ncsc_nl"):
        assert name not in reg and not by[name].enabled and by[name].licence and by[name].note
    assert "cisa_ics" in reg
