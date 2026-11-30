"""Ubuntu notices: enrichment only (D2), paging down to the watermark, one write per CVE."""
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import _MODULES, load_all
from threatlens.collectors import ubuntu as ub
from threatlens.collectors.ubuntu import UbuntuCollector, notice_cves, parse_ts
from threatlens.model import Item, ItemType, SourceRef, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 25, 8, 0, tzinfo=timezone.utc)
SHARED = "CVE-2026-99221"      # listed by USN-9190-1, USN-9173-3 and USN-9167-3


def notices() -> list[dict]:
    return json.loads((FIX / "ubuntu_notices_sample.json").read_text(encoding="utf-8"))["notices"]


class Api:
    def __init__(self, rows=None, per_page=None):
        self.rows = rows if rows is not None else notices()
        self.offsets: list[int] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        q = dict(request.url.params)
        off, lim = int(q["offset"]), int(q["limit"])
        self.offsets.append(off)
        if isinstance(self.rows, dict):
            return httpx.Response(200, json=self.rows)
        return httpx.Response(200, json={"offset": off, "limit": lim, "total_results": len(self.rows),
                                         "notices": self.rows[off:off + lim]})


def collector(api: Api) -> UbuntuCollector:
    return UbuntuCollector(http=httpx.Client(transport=httpx.MockTransport(api)))


def cve_item(cve: str) -> Item:
    return Item(id=item_id(cve=cve), type=ItemType.VULNERABILITY, title=f"{cve} title", identifiers=[cve],
                published_at=T0 - timedelta(days=9), sources=[SourceRef(source="nvd", url="https://nvd.nist.gov/x", fetched_at=T0)])


def stored(conn, iid):
    row = conn.execute("SELECT * FROM items WHERE id = %s", (iid,)).fetchone()
    return db._row_to_item(row) if row else None


def last_run(conn, when):
    db.ensure_source(conn, "ubuntu", interval_minutes=60)
    db.record_success(conn, "ubuntu", when, at=when)


def test_registered_and_helpers():
    assert "ubuntu" in load_all() and _MODULES.index("redhat") < _MODULES.index("ubuntu") < _MODULES.index("epss")
    assert parse_ts("2026-11-24T08:42:57.013112") == datetime(2026, 11, 24, 8, 42, 57, 13112, tzinfo=timezone.utc)
    assert parse_ts("never") is None and parse_ts(None) is None
    assert notice_cves({"cves_ids": ["cve-2026-1111", "CVE-2026-1111", "junk", 5]}) == ["CVE-2026-1111"]


def test_links_stored_cves_once_and_never_creates(conn):
    db.upsert_items(conn, [cve_item(SHARED), cve_item("CVE-2026-89996")], now=T0)
    last_run(conn, T0 - timedelta(days=2))
    report = collector(Api()).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    assert report.info["notices"] == 6 and report.info["cves_linked"] == 2 and report.fetched == 2, \
        "a CVE in three notices is written once"
    assert conn.execute("SELECT count(*) AS n FROM items").fetchone()["n"] == 2, "D2: no feed items, no new CVEs"
    it = stored(conn, f"cve:{SHARED}")
    assert it.title == f"{SHARED} title" and it.published_at == T0 - timedelta(days=9), "never rewrites a CVE"
    assert it.extra == {"ubuntu_fix_available": True}
    assert [s.url for s in it.sources if s.source == "ubuntu"] == [f"https://ubuntu.com/security/{SHARED}"]

    last_run(conn, T0 - timedelta(days=2))    # the same notices read again
    again = collector(Api()).run(conn, now=T0 + timedelta(hours=1), force=True)
    assert again.status == "ok" and again.fetched == 0 and again.info["cves_already_linked"] == 2


def test_pages_stop_at_the_watermark(conn, monkeypatch):
    monkeypatch.setattr(ub, "PER_PAGE", 2)
    last_run(conn, datetime(2026, 11, 24, 8, 41, 5, tzinfo=timezone.utc))
    api = Api()
    report = collector(api).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.info["notices"] == 3
    assert api.offsets == [0, 2], "stops on the first page that reaches older notices"


def test_hidden_and_undated_notices_are_skipped(conn):
    rows = notices()
    rows[0]["is_hidden"] = True
    rows[1]["published"] = "soon"
    db.upsert_items(conn, [cve_item("CVE-2026-89996"), cve_item("CVE-2026-90182")], now=T0)
    last_run(conn, T0 - timedelta(days=2))
    report = collector(Api(rows)).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.info["skipped_hidden"] == 1 and report.info["notices"] == 4
    assert report.info["cves_linked"] == 0


def test_bad_answers_fail_the_source(conn, monkeypatch):
    last_run(conn, T0 - timedelta(days=2))
    assert collector(Api({"error": "x"})).run(conn, now=T0, force=True).status == "failed"
    monkeypatch.setattr(ub, "MAX_PAGES", 2)
    monkeypatch.setattr(ub, "PER_PAGE", 1)
    endless = [copy.deepcopy(notices()[0]) for _ in range(10)]
    report = collector(Api(endless)).run(conn, now=T0, force=True)
    assert report.status == "failed" and "within 2 pages" in report.error


def test_fetch_needs_the_connection():
    with pytest.raises(RuntimeError):
        list(UbuntuCollector().fetch(T0))
