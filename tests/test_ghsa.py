"""GitHub advisories through OSV: CVSS maths, change list reading, zip baseline, decisions A/B/C in the DB."""
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

import httpx
import pytest

from threatlens import cvss, db, http
from threatlens.collectors import load_all
from threatlens.collectors import ghsa as gh
from threatlens.collectors.ghsa import GhsaCollector, changed_ids, packages, parse_ts, severity, usable
from threatlens.model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 25, 7, 0, tzinfo=timezone.utc)
WITH_CVE, NO_CVE, V4_ONLY = "GHSA-h57j-5f5m-789v", "GHSA-47w9-6r3f-938g", "GHSA-jp3c-6v3g-mpxv"
CVE = "CVE-2026-104884"


def rec(ghsa: str) -> dict:
    return json.loads((FIX / f"ghsa_{ghsa}.json").read_text(encoding="utf-8"))


# -- CVSS v3 -------------------------------------------------------------------------------
@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
    ("CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H/E:P", 9.1),   # temporal part ignored
])
def test_cvss3_base_scores_match_the_first_calculator(vector, score):
    assert cvss.base_score(vector) == score


@pytest.mark.parametrize("bad", [
    None, 7, "", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",           # A missing
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",       # bad value
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H",       # bad scope
    "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # repeated metric
    "CVSS:3.1/AVN/AC:L", "CVSS:3.1/" + "A" * 300,
])
def test_cvss3_refuses_anything_else(bad):
    assert cvss.base_score(bad) is None


def test_roundup_is_float_safe():
    assert cvss.roundup(4.00001) == 4.1
    assert cvss.roundup(4.000001) == 4.0, "below the spec's 5-decimal step: float noise"
    assert cvss.roundup(4.0) == 4.0
    assert cvss.roundup(4.02) == 4.1


# -- record helpers ------------------------------------------------------------------------
def test_parse_ts_reads_osv_nanoseconds_and_refuses_junk():
    assert parse_ts("2026-11-25T06:45:17.754561954Z") == datetime(2026, 11, 25, 6, 45, 17, 754561, tzinfo=timezone.utc)
    assert parse_ts("2026-11-20T23:46:56Z") == datetime(2026, 11, 20, 23, 46, 56, tzinfo=timezone.utc)
    assert parse_ts("2026-11-20T23:46:56") == datetime(2026, 11, 20, 23, 46, 56, tzinfo=timezone.utc)
    for junk in (None, "", "yesterday", 5):
        assert parse_ts(junk) is None


def test_severity_v3_number_else_github_word():
    assert severity(rec(WITH_CVE)) == (5.4, SeverityLabel.MEDIUM, "moderate")
    assert severity(rec(NO_CVE)) == (9.9, SeverityLabel.CRITICAL, "critical")
    assert severity(rec(V4_ONLY)) == (None, SeverityLabel.HIGH, "high")
    assert severity({}) == (None, SeverityLabel.UNRATED, None)


def test_packages_keep_fixed_versions_and_limits():
    assert packages(rec(WITH_CVE)) == [{"ecosystem": "Packagist", "name": "contao/core-bundle", "fixed": ["5.3.50", "5.7.12"]}]
    many = {"affected": [{"package": {"ecosystem": "npm", "name": f"p{i}\x00"},
                          "ranges": [{"events": [{"introduced": "0"}] + [{"fixed": f"1.{j}"} for j in range(9)]}]}
                         for i in range(30)] + [{"package": {"name": "no-ecosystem"}}, None]}
    got = packages(many)
    assert len(got) == gh.MAX_PACKAGES and got[0] == {"ecosystem": "npm", "name": "p0",
                                                       "fixed": ["1.0", "1.1", "1.2", "1.3", "1.4"]}


def test_usable_only_reviewed_live_ghsa():
    assert usable(rec(WITH_CVE))
    assert not usable({**rec(WITH_CVE), "withdrawn": "2026-11-24T00:00:00Z"})
    assert not usable({**rec(WITH_CVE), "database_specific": {"github_reviewed": False}})
    assert not usable({"id": "MAL-2026-20282"}) and not usable({"id": "PYSEC-2022-15"})
    assert not usable({"id": "GHSA-bad"}) and not usable({"id": "RHSA-2026:1"}) and not usable("x")


def test_changed_ids_stop_at_the_first_older_line():
    lines = ["2026-11-25T06:00:00Z,GHSA-2222-3333-4444", "2026-11-25T05:00:00Z,MAL-2026-1",
             "junk", "bad-date,GHSA-cccc-cccc-cccc", "2026-11-25T04:00:00.123456789Z,PyPI/GHSA-5555-6666-7777",
             "2026-11-25T04:00:00Z,GHSA-2222-3333-4444", "2026-11-24T00:00:00Z,GHSA-8888-9999-cccc"]
    ids, done = changed_ids(lines, T0 - timedelta(hours=4))
    assert ids == ["GHSA-2222-3333-4444", "GHSA-5555-6666-7777"] and done
    assert changed_ids(lines[:2], T0 - timedelta(hours=4)) == (["GHSA-2222-3333-4444"], False)


def test_cve_from_title_only_when_no_alias():
    ms = {"id": "GHSA-6856-87hx-p5x7", "aliases": None,
          "summary": "Microsoft Security Advisory CVE-2026-105544 - .NET Elevation of Privilege Vulnerability"}
    assert gh.cves_of(ms) == ["CVE-2026-105544"]
    assert gh.cves_of({**ms, "aliases": ["CVE-2026-1111"]}) == ["CVE-2026-1111"], "aliases win"
    assert gh.cves_of({"summary": "fixes XCVE-2026-1234 and CVE-2026-12-x"}) == []
    assert gh.cves_of({"summary": 5}) == [] and gh.cves_of({}) == []


def test_item_id_accepts_ghsa():
    assert item_id(advisory=NO_CVE) == "advisory:GHSA-47W9-6R3F-938G"
    with pytest.raises(ValueError):
        item_id(advisory="GHSA-0000-0000-0000")   # 0 is not in GitHub's alphabet


# -- a fake bucket -------------------------------------------------------------------------
class Bucket:
    """Serves {eco}/modified_id.csv (with Range), {eco}/{id}.json and {eco}/all.zip."""

    def __init__(self, lists=None, records=None, zips=None, ignore_range=False):
        self.lists = lists or {}            # eco -> list of "modified,ID" lines
        self.records = records or {}        # (eco, id) -> dict
        self.zips = zips or {}              # eco -> bytes
        self.ignore_range = ignore_range
        self.requests: list[str] = []
        self.ranges: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.path).lstrip("/")
        self.requests.append(path)
        eco, _, name = path.rpartition("/")
        if name == "modified_id.csv":
            body = "".join(f"{line}\n" for line in self.lists.get(eco, [])).encode()
            rng = request.headers.get("Range")
            if rng and not self.ignore_range:
                self.ranges.append(rng)
                start, end = (int(x) for x in rng.removeprefix("bytes=").split("-"))
                return httpx.Response(206, content=body[start:end + 1])
            return httpx.Response(200, content=body)
        if name == "all.zip":
            return httpx.Response(200, content=self.zips[eco]) if eco in self.zips else httpx.Response(404)
        rid = name.removesuffix(".json")
        if (eco, rid) in self.records:
            return httpx.Response(200, json=self.records[(eco, rid)])
        return httpx.Response(404)


def collector(bucket: Bucket) -> GhsaCollector:
    c = GhsaCollector(http=httpx.Client(transport=httpx.MockTransport(bucket)))
    c.clock = lambda: T0
    return c


def last_run_an_hour_ago(conn) -> None:
    db.ensure_source(conn, "ghsa", interval_minutes=60)
    db.record_success(conn, "ghsa", T0 - timedelta(hours=1), at=T0 - timedelta(hours=1))


def cve_item(cve: str, *, score: float | None = None) -> Item:
    return Item(id=item_id(cve=cve), type=ItemType.VULNERABILITY, title=f"{cve} in Contao", identifiers=[cve],
                published_at=T0 - timedelta(days=5), severity_score=score,
                severity_label=SeverityLabel.HIGH if score else SeverityLabel.UNRATED,
                severity_origin=SeverityOrigin.NVD if score else None,
                sources=[SourceRef(source="cve_program", url=f"https://www.cve.org/CVERecord?id={cve}", fetched_at=T0)])


def live_bucket() -> Bucket:
    when = "2026-11-25T06:30:00.000000001Z"
    return Bucket(
        lists={"Packagist": [f"{when},{WITH_CVE}"], "Go": [f"{when},{NO_CVE}", f"{when},MAL-2026-1",
                                                           f"{when},{V4_ONLY}", "2026-10-01T00:00:00Z,GHSA-old"]},
        records={("Packagist", WITH_CVE): rec(WITH_CVE), ("Go", NO_CVE): rec(NO_CVE), ("Go", V4_ONLY): rec(V4_ONLY)},
    )


def stored(conn, iid):
    return db._row_to_item(conn.execute("SELECT * FROM items WHERE id = %s", (iid,)).fetchone())


def test_registered_after_red_hat_before_news_and_epss():
    from threatlens.collectors import _MODULES
    assert "ghsa" in load_all()
    assert _MODULES.index("redhat") < _MODULES.index("ghsa") < _MODULES.index("news") < _MODULES.index("epss")


def test_delta_run_links_stored_cve_and_adds_no_cve_items(conn):
    db.upsert_items(conn, [cve_item(CVE)], now=T0)
    last_run_an_hour_ago(conn)
    bucket = live_bucket()
    report = collector(bucket).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    assert report.info["cves_linked"] == 1 and report.info["own_items"] == 2
    assert report.info["per_ecosystem"]["Go"] == 2 and "baseline" not in report.info
    assert not any(p.endswith("all.zip") for p in bucket.requests)
    assert not any("MAL-" in p or "GHSA-old" in p for p in bucket.requests), "only the window's GHSA records are read"

    cve = stored(conn, f"cve:{CVE}")
    assert cve.title == f"{CVE} in Contao", "never a title from GitHub"
    assert cve.published_at == T0 - timedelta(days=5), "never a date from GitHub"
    assert WITH_CVE in cve.identifiers and "contao/core-bundle" in cve.products
    assert cve.extra["ghsa_packages"][0]["fixed"] == ["5.3.50", "5.7.12"] and cve.extra["ghsa_severity"] == "moderate"
    assert (cve.severity_score, cve.severity_origin) == (5.4, SeverityOrigin.VENDOR), "decision C: fills an empty score"
    assert [s.url for s in cve.sources if s.source == "ghsa"] == [f"https://github.com/advisories/{WITH_CVE}"]

    own = stored(conn, item_id(advisory=NO_CVE))
    assert own.type == ItemType.VULNERABILITY and own.title.startswith("LXD has restricted project bypass")
    assert own.identifiers == [NO_CVE, "GO-2026-6932"] and own.severity_score == 9.9
    assert own.products == ["github.com/canonical/lxd"] and own.extra["cwes"] == ["CWE-862"]
    assert own.published_at == datetime(2026, 11, 6, 19, 51, 26, tzinfo=timezone.utc)
    v4 = stored(conn, item_id(advisory=V4_ONLY))
    assert (v4.severity_score, v4.severity_label, v4.severity_origin) == (None, SeverityLabel.HIGH, SeverityOrigin.VENDOR)

    again = collector(live_bucket()).run(conn, now=T0 + timedelta(hours=1), force=True)
    assert again.status == "ok" and again.added == 0 and again.updated == 0, "a repeat changes nothing"


def test_github_score_never_replaces_a_stored_score(conn):
    db.upsert_items(conn, [cve_item(CVE, score=8.8)], now=T0)
    last_run_an_hour_ago(conn)
    assert collector(live_bucket()).run(conn, now=T0, force=True).status == "ok"
    cve = stored(conn, f"cve:{CVE}")
    assert (cve.severity_score, cve.severity_origin) == (8.8, SeverityOrigin.NVD)
    assert cve.extra["ghsa_severity"] == "moderate"


def test_cve_not_stored_is_never_created(conn):
    last_run_an_hour_ago(conn)
    report = collector(live_bucket()).run(conn, now=T0, force=True)
    assert report.info["cves_not_stored"] == 1 and report.added == 2
    assert conn.execute("SELECT count(*) AS n FROM items WHERE id LIKE 'cve:%%'").fetchone()["n"] == 0


def test_change_list_read_in_growing_ranges(conn, monkeypatch):
    monkeypatch.setattr(gh, "MAX_DELTA_RECORDS", 3000)
    since = T0 - timedelta(days=2)
    # 3,000 lines newer than `since` (> the first 64 KB), then older ones
    alphabet = "23456789cfghjmpqrvwx"
    def gid(i):
        return "GHSA-" + "".join(alphabet[(i // 20 ** k) % 20] for k in range(4)) + "-2222-3333"
    lines = [f"{(T0 - timedelta(seconds=30 * i)).isoformat()},{gid(i)}" for i in range(2500)]
    lines += [f"{(T0 - timedelta(days=3)).isoformat()},{gid(9999)}"] * 2000
    bucket = Bucket(lists={"npm": lines})
    c = collector(bucket)
    ids = c._changed("npm", since)
    assert len(ids) == 2500 and bucket.ranges[0] == "bytes=0-65535" and len(bucket.ranges) == 2
    whole = Bucket(lists={"npm": lines}, ignore_range=True)
    assert len(collector(whole)._changed("npm", since)) == 2500
    too_many = Bucket(lists={"npm": [f"{T0.isoformat()},{gid(i)}" for i in range(gh.MAX_DELTA_RECORDS + 1)]})
    assert collector(too_many)._changed("npm", since) is None
    assert collector(Bucket())._changed("Pub", since) == []


def test_too_many_changes_fall_back_to_the_zip(conn, monkeypatch):
    monkeypatch.setattr(gh, "MAX_DELTA_RECORDS", 1)
    monkeypatch.setattr(gh, "ECOSYSTEMS", ("Go",))
    bucket = live_bucket()
    fresh = (T0 - timedelta(minutes=10)).isoformat()
    bucket.zips["Go"] = zip_of({f"{NO_CVE}.json": {**rec(NO_CVE), "modified": fresh},
                                f"{V4_ONLY}.json": {**rec(V4_ONLY), "modified": fresh},
                                "GHSA-cccc-cccc-cccc.json": {**rec(V4_ONLY), "id": "GHSA-cccc-cccc-cccc"}})
    last_run_an_hour_ago(conn)
    report = collector(bucket).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.info["baseline"] == ["Go"] and report.added == 2


def zip_of(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in members.items():
            z.writestr(name, body if isinstance(body, (bytes, str)) else json.dumps(body))
    return buf.getvalue()


def test_first_run_reads_all_zip_within_the_window(conn, monkeypatch):
    monkeypatch.setattr(gh, "ECOSYSTEMS", ("Go", "Packagist"))
    old = {**rec(V4_ONLY), "id": "GHSA-cccc-cccc-cccc", "modified": "2024-01-01T00:00:00Z"}
    bucket = Bucket(zips={
        "Go": zip_of({f"{NO_CVE}.json": rec(NO_CVE), "GHSA-cccc-cccc-cccc.json": old, "MAL-2026-1.json": {"id": "MAL-2026-1"},
                      "GHSA-broken.json": "{not json", "../GHSA-evil-path.json": rec(V4_ONLY)}),
        "Packagist": zip_of({f"{NO_CVE}.json": rec(NO_CVE)}),   # same advisory in two folders: one item
    })
    report = collector(bucket).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    assert report.info["baseline"] == ["Go", "Packagist"]
    ids = {r["id"] for r in conn.execute("SELECT id FROM items")}
    assert ids == {item_id(advisory=NO_CVE), item_id(advisory=V4_ONLY)}, "old, MAL and broken members skipped"


def test_huge_record_is_skipped_but_a_zip_bomb_fails(conn, monkeypatch):
    monkeypatch.setattr(gh, "ECOSYSTEMS", ("Go",))
    huge = b'{"id": "' + b"x" * (gh.MAX_RECORD_BYTES + 10) + b'"}'
    bucket = Bucket(zips={"Go": zip_of({"GHSA-2222-2222-2222.json": huge, f"{NO_CVE}.json": rec(NO_CVE)})})
    report = collector(bucket).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.added == 1
    assert report.info["records_too_large"] == ["GHSA-2222-2222-2222"] and report.info["records_too_large_count"] == 1

    bomb = Bucket(zips={"Go": zip_of({f"{NO_CVE}.json": b" " * (2 << 20)})})   # 2 MB of spaces: packs ~1000x
    monkeypatch.setattr(gh, "MAX_RECORD_BYTES", 4 << 20)
    conn.execute("DELETE FROM source_state WHERE source = 'ghsa'")   # a first run again: all.zip
    conn.commit()
    report = collector(bomb).run(conn, now=T0, force=True)
    assert report.status == "failed" and "zip bomb" in report.error


def test_skipped_ids_are_capped(monkeypatch):
    c = GhsaCollector()
    for i in range(gh.MAX_NOTED + 5):
        c._note("records_missing", f"GHSA-{i}")
    assert len(c.info["records_missing"]) == gh.MAX_NOTED and c.info["records_missing_count"] == gh.MAX_NOTED + 5


def test_missing_record_is_noted_not_fatal(conn, monkeypatch):
    monkeypatch.setattr(gh, "ECOSYSTEMS", ("Go",))
    bucket = live_bucket()
    del bucket.records[("Go", V4_ONLY)]
    last_run_an_hour_ago(conn)
    report = collector(bucket).run(conn, now=T0, force=True)
    assert report.status == "ok" and report.info["records_missing"] == [V4_ONLY] and report.added == 1
    assert report.info["records_missing_count"] == 1


def test_hostile_record_text_is_cleaned_and_clipped(conn, monkeypatch):
    monkeypatch.setattr(gh, "ECOSYSTEMS", ("Go",))
    evil = {**rec(NO_CVE), "summary": "<script>x</script>\x00 " + "A" * 500, "details": "d\x00" * 2000,
            "aliases": ["CVE-bad", 7, "GO-2026-6932"], "published": "not a date", "modified": "2026-11-25T06:00:00Z"}
    bucket = Bucket(lists={"Go": [f"2026-11-25T06:30:00Z,{NO_CVE}"]}, records={("Go", NO_CVE): evil})
    last_run_an_hour_ago(conn)
    report = collector(bucket).run(conn, now=T0, force=True)
    assert report.status == "ok", report.error
    it = stored(conn, item_id(advisory=NO_CVE))
    assert "\x00" not in it.title + it.summary and len(it.title) <= gh.TITLE_MAX and len(it.summary) <= gh.SUMMARY_MAX
    assert it.identifiers == [NO_CVE, "CVE-bad", "GO-2026-6932"], "a bad CVE alias is not a link, numbers dropped"
    assert it.published_at == datetime(2026, 11, 25, 6, 0, tzinfo=timezone.utc), "falls back to modified"


def test_convert_titles_without_a_summary():
    c = GhsaCollector()
    r = {**rec(NO_CVE), "summary": ""}
    assert c.convert({"kind": "advisory", "rec": r}).title == "Go package github.com/canonical/lxd: security advisory"
    assert c.convert({"kind": "advisory", "rec": {**r, "affected": []}}).title == f"GitHub advisory {NO_CVE}"
    assert c.convert({"kind": "advisory", "rec": {**r, "published": None, "modified": None}}) is None


def test_fetch_needs_the_connection():
    with pytest.raises(RuntimeError):
        list(GhsaCollector().fetch(T0))


def test_lookup_reports_unrated(conn):
    db.upsert_items(conn, [cve_item(CVE), cve_item("CVE-2026-1111", score=7.5)], now=T0)
    got = db.lookup(conn, [f"cve:{CVE}", "cve:CVE-2026-1111"], "ghsa")
    assert got[f"cve:{CVE}"].unrated and not got["cve:CVE-2026-1111"].unrated
