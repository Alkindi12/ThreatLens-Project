"""EPSS collector: header parsing, enrich-only upsert, unchanged rows skipped, whole-percent notes, 304, bad files."""
import gzip
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from threatlens import db
from threatlens.collectors import load_all
from threatlens.collectors.epss import EpssCollector, parse_header
from threatlens.model import Item, ItemType, SourceRef, item_id

T0 = datetime(2026, 11, 17, 14, 0, tzinfo=timezone.utc)
HEADER = "#model_version:v2026.06.15,score_date:2026-11-16T12:03:16Z"


def csv_gz(rows: list[tuple[str, str]], header: str = HEADER, columns: str = "cve,epss,percentile") -> bytes:
    lines = [header, columns] + [f"{cve},{epss},0.50000" for cve, epss in rows]
    return gzip.compress(("\n".join(lines) + "\n").encode())


class Feed:
    """Mock EPSS server: 'current' redirects to a dated file that carries an ETag; 304 on a match."""

    def __init__(self, body: bytes, etag='"d1"'):
        self.body, self.etag, self.requests = body, etag, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path.endswith("-current.csv.gz"):
            return httpx.Response(302, headers={"Location": "epss_scores-2026-11-16.csv.gz"})
        if request.headers.get("If-None-Match") == self.etag:
            return httpx.Response(304, headers={"ETag": self.etag})
        return httpx.Response(200, headers={"ETag": self.etag, "Last-Modified": "Mon, 16 Nov 2026 13:30:37 GMT"},
                              content=self.body)


class SmallEpss(EpssCollector):
    min_rows = 3  # the fixtures are tiny


def collector(feed: Feed) -> SmallEpss:
    return SmallEpss(http=httpx.Client(transport=httpx.MockTransport(feed), follow_redirects=True))


def cve_item(cve: str, epss: float | None = None, published=datetime(2026, 11, 1, tzinfo=timezone.utc)) -> Item:
    return Item(
        id=item_id(cve=cve), type=ItemType.VULNERABILITY, title=f"{cve} title", summary="from the CVE Program",
        identifiers=[cve], published_at=published, exploit_probability=epss,
        sources=[SourceRef(source="cve_program", url=f"https://www.cve.org/CVERecord?id={cve}", fetched_at=published)],
    )


def stored(conn, cve: str) -> dict:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM items WHERE id = %s", (item_id(cve=cve),))
        return cur.fetchone()


# -- header --------------------------------------------------------------------

def test_parse_header_reads_model_and_date():
    assert parse_header(HEADER + "\n") == {"model_version": "v2026.06.15", "score_date": "2026-11-16T12:03:16Z"}


@pytest.mark.parametrize("line", [
    "cve,epss,percentile",                                  # no comment line at all
    "#model_version:v2026.06.15",                           # no score_date
    "#model_version:v2026.06.15,score_date:yesterday",      # unparseable date
])
def test_parse_header_rejects_bad_lines(line):
    with pytest.raises(ValueError):
        parse_header(line)


def test_registered_and_runs_last():
    reg = load_all()
    assert reg["epss"] is EpssCollector and list(reg)[-1] == "epss", "EPSS scores items the others created"


# -- full runs -----------------------------------------------------------------

def test_enriches_stored_cves_only_and_never_inserts(conn):
    db.upsert_items(conn, [cve_item("CVE-2026-0001"), cve_item("CVE-2026-0002", epss=0.031)], now=T0 - timedelta(days=1))
    feed = Feed(csv_gz([("CVE-2026-0001", "0.64213"), ("CVE-2026-0002", "0.03104"), ("CVE-1999-0001", "0.04753")]))
    report = collector(feed).run(conn, now=T0)

    assert report.status == "ok", report.error
    assert report.info == {"model_version": "v2026.06.15", "score_date": "2026-11-16T12:03:16Z",
                           "rows_in_file": 3, "not_stored": 1, "unchanged_score": 1}
    assert report.fetched == 1 and report.updated == 0 and report.added == 0 and report.not_found == 0
    one = stored(conn, "CVE-2026-0001")
    assert float(one["exploit_probability"]) == 0.6421, "rounded to the column's 4 decimals"
    assert one["change_note"] is None, "a first EPSS score is enrichment, not news: stored silently"
    assert one["last_changed_at"] == T0 - timedelta(days=1)
    assert one["title"] == "CVE-2026-0001 title" and one["summary"] == "from the CVE Program", "text untouched"
    assert one["published_at"] == datetime(2026, 11, 1, tzinfo=timezone.utc), "stand-in date never applied"
    assert [s["source"] for s in one["sources"]] == ["cve_program", "epss"]
    assert stored(conn, "CVE-1999-0001") is None, "EPSS never creates items"


def test_invisible_moves_are_not_written_small_moves_are_silent_big_ones_are_news(conn):
    ids = [f"CVE-2026-000{n}" for n in range(1, 5)]
    db.upsert_items(conn, [cve_item(c) for c in ids], now=T0 - timedelta(days=2))
    pad = [("CVE-2026-9999", "0.1")]
    day1 = [("CVE-2026-0001", "0.0120"), ("CVE-2026-0002", "0.0500"), ("CVE-2026-0003", "0.0500"), ("CVE-2026-0004", "0.4000")]
    collector(Feed(csv_gz(day1 + pad), etag='"d1"')).run(conn, now=T0 - timedelta(days=1))
    written = {c: stored(conn, c)["updated_at"] for c in ids}
    before = {c: stored(conn, c)["last_changed_at"] for c in ids}

    day2 = [("CVE-2026-0001", "0.0130"),   # +0.1 point: invisible, not even written (Neon data out)
            ("CVE-2026-0002", "0.0712"),   # 5 % -> 7 %: stored, but not news
            ("CVE-2026-0003", "0.1100"),   # 5 % -> 11 %: crosses 10 %: news
            ("CVE-2026-0004", "0.5200")]   # 40 % -> 52 %: crosses 50 % (and rises 12): news
    report = collector(Feed(csv_gz(day2 + pad), etag='"d2"')).run(conn, now=T0)
    assert report.status == "ok" and report.fetched == 3, "the invisible move is skipped before the database"
    one, two, three, four = (stored(conn, c) for c in ids)
    assert float(one["exploit_probability"]) == 0.012 and one["updated_at"] == written["CVE-2026-0001"]
    assert float(two["exploit_probability"]) == 0.0712 and two["last_changed_at"] == before["CVE-2026-0002"]
    assert three["change_note"] == "EPSS 5 % → 11 %" and four["change_note"] == "EPSS 40 % → 52 %"
    assert report.updated == 2 and report.unchanged == 1
    assert sorted(report.changes) == ["cve:CVE-2026-0003: EPSS 5 % → 11 %", "cve:CVE-2026-0004: EPSS 40 % → 52 %"]


def test_not_modified_does_nothing(conn):
    db.upsert_items(conn, [cve_item("CVE-2026-0001")], now=T0 - timedelta(days=1))
    feed = Feed(csv_gz([("CVE-2026-0001", "0.5"), ("CVE-2026-0002", "0.1"), ("CVE-2026-0003", "0.1")]))
    assert collector(feed).run(conn, now=T0).status == "ok"
    report = collector(feed).run(conn, now=T0 + timedelta(hours=1))
    assert report.status == "ok" and report.not_modified and report.fetched == 0
    assert feed.requests[-1].headers["If-None-Match"] == '"d1"', "validators survive the redirect"


def test_not_due_within_the_hour(conn):
    feed = Feed(csv_gz([("CVE-2026-0001", "0.5")] * 3))
    collector(feed).run(conn, now=T0)
    n = len(feed.requests)
    assert collector(feed).run(conn, now=T0 + timedelta(minutes=59)).status == "skipped"
    assert len(feed.requests) == n


@pytest.mark.parametrize("body, message", [
    (csv_gz([("CVE-2026-0001", "0.5")] * 3, header="cve,epss,percentile", columns="CVE-2026-0001,0.5,0.5"), "header"),
    (csv_gz([("CVE-2026-0001", "0.5")] * 3, columns="id,score"), "columns"),
    (csv_gz([("CVE-2026-0001", "0.5")]), "truncated"),
    (b"not gzip at all", "gzip"),
])
def test_bad_file_fails_and_writes_nothing(conn, body, message):
    db.upsert_items(conn, [cve_item("CVE-2026-0001")], now=T0 - timedelta(days=1))
    report = collector(Feed(body)).run(conn, now=T0)
    assert report.status == "failed", message
    assert stored(conn, "CVE-2026-0001")["exploit_probability"] is None
    state = db.get_source_state(conn, "epss")
    assert state["consecutive_failures"] == 1 and state["http_etag"] is None, "a failed file is fetched again"


def test_bad_score_counts_as_convert_error(conn):
    db.upsert_items(conn, [cve_item("CVE-2026-0001"), cve_item("CVE-2026-0002")], now=T0 - timedelta(days=1))
    report = collector(Feed(csv_gz([("CVE-2026-0001", "n/a"), ("CVE-2026-0002", "0.2"), ("CVE-2026-0003", "0.1")]))).run(conn, now=T0)
    assert report.status == "ok" and report.convert_errors == 1 and report.updated == 0, "first scores are silent"
    assert float(stored(conn, "CVE-2026-0002")["exploit_probability"]) == 0.2, "the good row is still applied"


# -- db.upsert_items(insert_new=False) ------------------------------------------

def test_upsert_insert_new_false_counts_not_found(conn):
    result = db.upsert_items(conn, [cve_item("CVE-2026-0001")], now=T0, insert_new=False)
    assert (result.added, result.not_found) == (0, 1)
    assert stored(conn, "CVE-2026-0001") is None
