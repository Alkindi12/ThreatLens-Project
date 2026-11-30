"""CISA KEV collector: conversion from a real sample, full run via a mock feed, 304 handling."""
import json
from datetime import date, datetime, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import load_all
from threatlens.collectors.cisa_kev import FEED_URL, CisaKevCollector, _references

SAMPLE = Path(__file__).parent / "fixtures" / "cisa_kev_sample.json"
T0 = datetime(2026, 11, 17, 9, 0, tzinfo=timezone.utc)


def sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def by_cve(cve: str) -> dict:
    return next(v for v in sample()["vulnerabilities"] if v["cveID"] == cve)


class Feed:
    """Mock KEV server: serves `body` with an ETag, answers 304 to a matching If-None-Match."""

    def __init__(self, body: dict | str, etag='"v1"'):
        self.body, self.etag, self.requests = body, etag, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.headers.get("If-None-Match") == self.etag:
            return httpx.Response(304, headers={"ETag": self.etag})
        headers = {"ETag": self.etag, "Last-Modified": "Fri, 13 Nov 2026 20:24:18 GMT"}
        if isinstance(self.body, str):
            return httpx.Response(200, headers=headers, text=self.body)
        return httpx.Response(200, headers=headers, json=self.body)


def collector(feed: Feed) -> CisaKevCollector:
    return CisaKevCollector(http=httpx.Client(transport=httpx.MockTransport(feed)))


# -- convert -------------------------------------------------------------------

def test_convert_maps_every_field():
    item = CisaKevCollector().convert(by_cve("CVE-2026-114713"))
    assert item.id == "cve:CVE-2026-114713" and item.type == "exploited_vulnerability"
    assert item.title == "UnrealIRCd Improper Neutralization of Delimiters Vulnerability"
    assert item.summary.startswith("UnrealIRCd UnrealIRCd contains an improper neutralization")
    assert item.identifiers == ["CVE-2026-114713"]
    assert item.published_at == datetime(2026, 11, 13, tzinfo=timezone.utc)
    assert item.exploited is True and item.exploited_since == date(2026, 11, 13)
    assert item.severity_label == "unrated" and item.severity_score is None, "KEV carries no score"
    assert item.vendors == ["UnrealIRCd"] and item.products == ["UnrealIRCd"]
    assert item.extra["kev_due_date"] == "2026-11-16"
    assert item.extra["kev_ransomware"] is False and item.extra["kev_forensic_triage"] is True
    assert item.extra["cwes"] == ["CWE-140"]
    assert item.extra["kev_references"] == [
        "https://forums.unrealircd.org/viewtopic.php?t=9487",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-114713",
    ], "BOD directive boilerplate links are dropped, vendor and NVD links kept"
    assert item.sources[0].source == "cisa_kev"
    assert item.sources[0].url.endswith("?search_api_fulltext=CVE-2026-114713")


def test_convert_edge_cases():
    c = CisaKevCollector()
    multi = c.convert(by_cve("CVE-2026-123039"))
    assert multi.products == [], "'Multiple Products' is a placeholder, not a product"
    assert multi.vendors == ["Check Point"] and multi.extra["cwes"] == ["CWE-732", "CWE-862"]
    none = c.convert(by_cve("CVE-2026-53362"))
    assert "cwes" not in none.extra
    ransom = c.convert(by_cve("CVE-2026-59310"))
    assert ransom.extra["kev_ransomware"] is True
    old = c.convert(by_cve("CVE-2020-29583"))
    assert old.exploited_since == date(2021, 11, 3) and old.extra["kev_forensic_triage"] is False


def test_convert_rejects_a_bad_cve_id():
    bad = dict(by_cve("CVE-2020-29583"), cveID="NOT-A-CVE")
    with pytest.raises(ValueError, match="not a CVE id"):
        CisaKevCollector().convert(bad)


def test_references_parsing():
    assert _references("") == []
    assert _references("https://a.test/x ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod ; https://a.test/x ; note without url") == ["https://a.test/x"]


# -- fetch + run against a mock feed -------------------------------------------

def test_full_run_then_304_then_changed_feed(conn):
    feed = Feed(sample())
    c = collector(feed)
    r = c.run(conn, now=T0)
    assert r.status == "ok" and (r.fetched, r.added, r.not_modified) == (5, 5, False)
    assert r.since is None, "full catalogue every run"
    state = db.get_source_state(conn, "cisa_kev")
    assert state["http_etag"] == '"v1"' and state["http_last_modified"].startswith("Fri, 13 Nov 2026")
    assert "If-None-Match" not in feed.requests[0].headers

    # catalogue unchanged: the server answers 304, nothing is written
    r = c.run(conn, now=T0, force=True)
    assert r.status == "ok" and r.not_modified is True and (r.fetched, r.added, r.unchanged) == (0, 0, 0)
    assert feed.requests[1].headers["If-None-Match"] == '"v1"'
    assert feed.requests[1].headers["If-Modified-Since"].startswith("Fri, 13 Nov 2026")
    state = db.get_source_state(conn, "cisa_kev")
    assert state["http_etag"] == '"v1"' and state["consecutive_failures"] == 0

    # catalogue changed: new etag, one entry now known-ransomware -> one real update
    body = sample()
    body["vulnerabilities"][0]["knownRansomwareCampaignUse"] = "Known"
    feed.body, feed.etag = body, '"v2"'
    r = c.run(conn, now=T0, force=True)
    assert r.status == "ok" and (r.fetched, r.added, r.updated, r.unchanged) == (5, 0, 1, 4)
    assert r.changes == ["cve:CVE-2026-114713: kev_ransomware changed"]
    assert db.get_source_state(conn, "cisa_kev")["http_etag"] == '"v2"'
    assert conn.execute("SELECT count(*) AS n FROM items WHERE exploited").fetchone()["n"] == 5


def test_malformed_feed_fails_the_source(conn):
    r = collector(Feed({"title": "x", "count": 0})).run(conn, now=T0)
    assert r.status == "failed" and "no 'vulnerabilities' list" in r.error
    r = collector(Feed("<html>maintenance</html>")).run(conn, now=T0, force=True)
    assert r.status == "failed" and "JSONDecodeError" in r.error
    body = sample(); body["count"] = 999
    r = collector(Feed(body)).run(conn, now=T0, force=True)
    assert r.status == "failed" and "count=999" in r.error
    assert db.get_source_state(conn, "cisa_kev")["consecutive_failures"] == 3
    assert conn.execute("SELECT count(*) AS n FROM items").fetchone()["n"] == 0


def test_server_error_is_retried_then_recorded(conn, monkeypatch):
    calls = []
    def handler(request):
        calls.append(request); return httpx.Response(503)
    monkeypatch.setattr("threatlens.http.time.sleep", lambda s: None)
    r = collector(handler).run(conn, now=T0)
    assert r.status == "failed" and "HTTP 503 after 3 attempt" in r.error and len(calls) == 3


def test_registered_and_full_history():
    assert load_all()["cisa_kev"] is CisaKevCollector
    assert CisaKevCollector.initial_lookback is None and CisaKevCollector.interval_minutes == 30
    assert FEED_URL.startswith("https://www.cisa.gov/")
