"""Have I Been Pwned breaches: E1 filters, E2 window, credit on every item, conditional requests."""
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import _MODULES, load_all, news
from threatlens.collectors.hibp import HibpCollector, parse_ts, skip_reason
from threatlens.model import ItemType, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 25, 9, 0, tzinfo=timezone.utc)


def breaches() -> list[dict]:
    return json.loads((FIX / "hibp_breaches_sample.json").read_text(encoding="utf-8"))


class Api:
    def __init__(self, body=None, status=200):
        self.body, self.status, self.headers_seen = body if body is not None else breaches(), status, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.headers_seen.append(dict(request.headers))
        if self.status != 200:
            return httpx.Response(self.status)
        return httpx.Response(200, json=self.body, headers={"ETag": '"b1"'})


def collector(api: Api, now: datetime = T0) -> HibpCollector:
    c = HibpCollector(http=httpx.Client(transport=httpx.MockTransport(api)))
    c.clock = lambda: now
    return c


def page_id(name: str) -> str:
    return item_id(url=f"https://haveibeenpwned.com/Breach/{name}")


def stored(conn, iid):
    row = conn.execute("SELECT * FROM items WHERE id = %s", (iid,)).fetchone()
    return db._row_to_item(row) if row else None


def test_registered_and_helpers():
    assert "hibp" in load_all() and _MODULES.index("cert_eu") < _MODULES.index("hibp") < _MODULES.index("news")
    assert parse_ts("2026-11-23T06:36:04Z") == datetime(2026, 11, 23, 6, 36, 4, tzinfo=timezone.utc)
    assert parse_ts("x") is None and parse_ts(None) is None
    good = {"Name": "Bromcom", "IsVerified": True}
    assert skip_reason(good) is None
    assert skip_reason({**good, "IsSensitive": True}) == "IsSensitive"
    assert skip_reason({**good, "IsVerified": False}) == "unverified"
    for bad in ({"Name": "../evil"}, {"Name": ""}, {"Name": 5}, "x", None):
        assert skip_reason(bad) == "malformed"


def test_e3_news_sites_are_configured_but_off():
    off = {f.name for f in news.FEEDS if not f.enabled}
    assert {"securityweek", "therecord", "krebsonsecurity", "darkreading"} <= off
    assert not off & set(load_all()), "a switched-off feed is never registered"


def test_first_run_keeps_e1_and_e2(conn):
    report = collector(Api()).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    info = report.info
    assert info["breaches"] == 7 and info["kept"] == 3
    assert info["skipped_IsSensitive"] == 1 and info["skipped_IsSpamList"] == 1 and info["skipped_unverified"] == 1
    assert info["older_than_window"] == 1
    ids = {r["id"] for r in conn.execute("SELECT id FROM items")}
    assert ids == {page_id(n) for n in ("Bromcom", "CastleRAT", "June2026StealerLogs")}

    it = stored(conn, page_id("Bromcom"))
    assert it.type == ItemType.BREACH and it.title == "Bromcom data breach: 355,051 accounts"
    assert it.published_at == datetime(2026, 11, 23, 6, 36, 4, tzinfo=timezone.utc)
    assert it.summary.startswith("In September 2026, UK education software provider") and "<a" not in it.summary
    assert len(it.summary) <= 400
    assert it.extra["breach_date"] == "2026-09-06" and it.extra["pwn_count"] == 355051
    assert it.extra["data_classes"] == ["Email addresses"] and it.extra["domain"] == "bromcom.com"
    assert (it.extra["publisher"], it.extra["licence"]) == ("Have I Been Pwned", "CC BY 4.0"), "visible credit"
    assert it.sources[0].url == "https://haveibeenpwned.com/Breach/Bromcom"
    assert "Data breach" in it.categories
    assert stored(conn, page_id("CastleRAT")).extra["malware_operation"] is True
    assert stored(conn, page_id("June2026StealerLogs")).extra["stealer_log"] is True


def test_later_runs_only_take_changed_breaches_and_send_etag(conn):
    api = Api()
    assert collector(api).run(conn, now=T0, force=True).status == "ok"
    body = breaches()
    for b in body:
        if b["Name"] == "Bromcom":
            b["PwnCount"], b["ModifiedDate"] = 400000, "2026-11-25T12:00:00Z"
    later = Api(body)
    report = collector(later, T0 + timedelta(hours=6)).run(conn, now=T0 + timedelta(hours=6), force=True)
    assert report.status == "ok" and report.info["kept"] == 1 and report.info["unchanged"] == 2
    assert report.updated == 1 and stored(conn, page_id("Bromcom")).extra["pwn_count"] == 400000
    assert later.headers_seen[0].get("if-none-match") == '"b1"'
    quiet = collector(Api(status=304), T0 + timedelta(hours=12)).run(conn, now=T0 + timedelta(hours=12), force=True)
    assert quiet.status == "ok" and quiet.not_modified and quiet.fetched == 0


def test_hostile_values_are_cleaned(conn):
    evil = copy.deepcopy(breaches()[0])
    evil.update({"Title": "<img src=x onerror=alert(1)>Shop\x00", "PwnCount": -5, "BreachDate": "<b>", "Domain": "",
                 "DataClasses": ["Passwords", 7, "<i>x</i>"], "Description": "<script>bad()</script>Plain text"})
    report = collector(Api([evil])).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    it = stored(conn, page_id("Bromcom"))
    assert it.title == "Shop data breach" and "<" not in it.summary
    assert "pwn_count" not in it.extra and "breach_date" not in it.extra and "domain" not in it.extra
    assert it.extra["data_classes"] == ["Passwords", "x"]


def test_not_a_list_fails(conn):
    assert collector(Api({"error": "x"})).run(conn, now=T0, force=True).status == "failed"


def test_bad_dates_are_dropped(conn):
    b = breaches()[0]
    report = collector(Api([{**b, "AddedDate": "soon"}])).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.info["older_than_window"] == 1 and report.added == 0
