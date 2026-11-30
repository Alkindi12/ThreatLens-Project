"""CVE Program collector: conversion from real records, delta and baseline modes against a mock GitHub."""
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db, http
from threatlens.collectors import load_all
from threatlens.collectors.cve_program import CveProgramCollector, _title_from_description, parse_ts

SAMPLE = json.loads((Path(__file__).parent / "fixtures" / "cve_program_sample.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 11, 17, 9, 0, tzinfo=timezone.utc)


def rec(key: str, **meta) -> dict:
    r = json.loads(json.dumps(SAMPLE[key]))
    r["cveMetadata"].update(meta)
    return r


def zip_bytes(records: list[dict], prefix="deltaCves/") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in records:
            z.writestr(f"{prefix}{r['cveMetadata']['cveId']}.json", json.dumps(r))
    return buf.getvalue()


def nested_zip_bytes(records: list[dict]) -> bytes:
    inner = zip_bytes(records, prefix="cves/2026/1xxx/")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("cves.zip", inner)
    return buf.getvalue()


class GitHub:
    """Mock api.github.com + release asset downloads."""

    def __init__(self):
        self.releases: list[dict] = []   # newest first, as GitHub returns them
        self.assets: dict[str, bytes] = {}
        self.requests: list[httpx.Request] = []

    def add_release(self, tag: str, published: str, delta: list[dict] | None = None, full: list[dict] | None = None):
        day, hhmm = tag[4:14], tag[15:19]
        assets = []
        if delta is not None:
            name = f"{day}_delta_CVEs_at_{hhmm}Z.zip"; url = f"https://github.com/dl/{tag}/{name}"
            self.assets[url] = zip_bytes(delta); assets.append({"name": name, "browser_download_url": url, "size": len(self.assets[url])})
        if full is not None:
            name = f"{day}_all_CVEs_at_midnight.zip.zip"; url = f"https://github.com/dl/{tag}/{name}"
            self.assets[url] = nested_zip_bytes(full); assets.append({"name": name, "browser_download_url": url, "size": len(self.assets[url])})
        self.releases.insert(0, {"tag_name": tag, "published_at": published, "assets": assets})
        self.releases.sort(key=lambda r: r["published_at"], reverse=True)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host == "api.github.com":
            page = int(request.url.params.get("page", 1)); per = int(request.url.params.get("per_page", 100))
            return httpx.Response(200, json=self.releases[(page - 1) * per: page * per])
        url = str(request.url)
        if url in self.assets:
            return httpx.Response(200, content=self.assets[url])
        return httpx.Response(404)


def collector(gh: GitHub) -> CveProgramCollector:
    return CveProgramCollector(http=httpx.Client(transport=httpx.MockTransport(gh)))


# -- convert -------------------------------------------------------------------

def test_convert_titled_record_with_v31():
    item = CveProgramCollector().convert(SAMPLE["titled_v31"])
    assert item.id == "cve:CVE-2024-38795" and item.type == "vulnerability"
    assert item.title.startswith("WordPress ListingPro plugin <= 2.9.4")
    assert item.summary and item.identifiers == ["CVE-2024-38795"]
    assert item.published_at == datetime(2024, 8, 29, 14, 8, 46, 179000, tzinfo=timezone.utc)
    assert item.source_updated_at is not None
    assert item.severity_origin == "vendor" and item.severity_score is not None and item.severity_label != "unrated"
    assert item.vendors == ["Emraan Cheema"] and item.products == ["ListingPro"]
    assert item.extra["cvss_version"] == "V3.1" and item.extra["cvss_vector"].startswith("CVSS:3.1/")
    assert item.extra["cve_assigner"] and item.extra["cve_references"]
    assert item.sources[0].source == "cve_program" and item.sources[0].url == "https://www.cve.org/CVERecord?id=CVE-2024-38795"


def test_convert_v4_preferred_over_v31():
    item = CveProgramCollector().convert(SAMPLE["v4_and_v31"])
    assert item.severity_score == 8.3 and item.severity_label == "high" and item.extra["cvss_version"] == "V4.0"
    assert item.extra["cwes"] == ["CWE-82"]


def test_convert_without_title_uses_description_start():
    item = CveProgramCollector().convert(SAMPLE["no_title"])
    assert item.title and len(item.title) <= 125 and item.title.endswith("…")
    assert item.summary.startswith(item.title[:-2].rstrip(" ,;:."))


def test_convert_without_cvss_is_unrated():
    item = CveProgramCollector().convert(SAMPLE["no_cvss"])
    assert item.severity_score is None and item.severity_label == "unrated" and item.severity_origin is None
    assert "cvss_vector" not in item.extra


def test_convert_multi_affected_and_placeholders():
    item = CveProgramCollector().convert(SAMPLE["multi_affected"])
    assert item.vendors == ["Johnson Controls"] and len(item.products) >= 3
    item = CveProgramCollector().convert(SAMPLE["na_vendor"])
    assert item.vendors == [] and item.products == [], "'n/a' is not a vendor"


def test_rejected_and_unpublished_are_skipped():
    c = CveProgramCollector()
    assert c.convert(SAMPLE["rejected"]) is None
    assert c.convert(rec("titled_v31", state="RESERVED")) is None
    assert c.convert(rec("titled_v31", datePublished=None)) is None


def test_helpers():
    assert parse_ts("2026-11-17T06:52:01.165Z") == datetime(2026, 11, 17, 6, 52, 1, 165000, tzinfo=timezone.utc)
    assert parse_ts("2024-09-23T17:25:00") == datetime(2024, 9, 23, 17, 25, tzinfo=timezone.utc)
    assert parse_ts("not a date") is None and parse_ts(None) is None
    assert _title_from_description("Short one.", "CVE-1") == "Short one"
    assert _title_from_description("", "CVE-2026-1") == "CVE-2026-1"
    long = "word " * 60
    t = _title_from_description(long, "CVE-1"); assert len(t) <= 125 and t.endswith("…")


# -- fetch: baseline then deltas ------------------------------------------------

def test_first_run_uses_baseline_and_keeps_only_the_window(conn, monkeypatch):
    monkeypatch.setenv("THREATLENS_INITIAL_LOOKBACK_DAYS", "30")
    gh = GitHub()
    inside = rec("titled_v31", datePublished=(NOW - timedelta(days=5)).isoformat())
    outside = rec("no_title", datePublished=(NOW - timedelta(days=45)).isoformat())
    gh.add_release("cve_2026-11-17_0100Z", "2026-11-17T01:30:00Z", delta=[rec("no_cvss")], full=[inside, outside, rec("rejected")])
    gh.add_release("cve_2026-11-17_0200Z", "2026-11-17T02:30:00Z", delta=[rec("no_cvss")])  # newest, has no full asset
    c = collector(gh)
    monkeypatch.setattr("threatlens.collectors.cve_program.datetime", _FixedDatetime)
    r = c.run(conn, now=NOW)
    assert r.status == "ok", r.error
    assert (r.fetched, r.added, r.skipped_records) == (1, 1, 0), "the 45-day-old record and the rejected one are filtered before convert"
    assert [req.url.host for req in gh.requests] == ["api.github.com", "github.com"]
    assert conn.execute("SELECT id FROM items").fetchone()["id"] == "cve:CVE-2024-38795"
    assert db.get_source_state(conn, "cve_program")["watermark"] == NOW - timedelta(minutes=10)


class _FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW if tz is None else NOW.astimezone(tz)


def test_delta_mode_takes_newest_zip_per_day_and_dedupes(conn, monkeypatch):
    monkeypatch.setattr("threatlens.collectors.cve_program.datetime", _FixedDatetime)
    gh = GitHub()
    # pretend the baseline ran yesterday 20:00
    db.ensure_source(conn, "cve_program"); db.record_success(conn, "cve_program", NOW - timedelta(hours=13), at=NOW - timedelta(hours=13))
    old_version = rec("titled_v31", dateUpdated="2026-11-16T21:00:00Z")
    old_version["containers"]["cna"]["title"] = "Older title"
    new_version = rec("titled_v31", dateUpdated="2026-11-17T07:00:00Z")
    gh.add_release("cve_2026-11-16_1900Z", "2026-11-16T19:30:00Z", delta=[rec("no_cvss")])            # before the watermark: ignored
    gh.add_release("cve_2026-11-16_2200Z", "2026-11-16T22:30:00Z", delta=[old_version])
    gh.add_release("cve_2026-11-16_2300Z", "2026-11-16T23:30:00Z", delta=[old_version, rec("v4_and_v31")])  # newest of the 16th
    gh.add_release("cve_2026-11-17_0700Z", "2026-11-17T07:30:00Z", delta=[new_version, rec("multi_affected")])
    gh.add_release("cve_2026-11-17_0800Z", "2026-11-17T08:30:00Z", delta=[new_version, rec("multi_affected"), rec("rejected")])  # newest of the 17th
    r = collector(gh).run(conn, now=NOW)
    assert r.status == "ok", r.error
    downloaded = [str(q.url) for q in gh.requests if q.url.host == "github.com"]
    assert downloaded == ["https://github.com/dl/cve_2026-11-16_2300Z/2026-11-16_delta_CVEs_at_2300Z.zip",
                          "https://github.com/dl/cve_2026-11-17_0800Z/2026-11-17_delta_CVEs_at_0800Z.zip"]
    assert (r.fetched, r.added, r.updated, r.skipped_records) == (5, 3, 0, 1), "titled_v31 twice → one item, newest wins; rejected skipped"
    assert conn.execute("SELECT title FROM items WHERE id='cve:CVE-2024-38795'").fetchone()["title"].startswith("WordPress ListingPro")


def test_no_new_release_is_an_empty_ok_run(conn, monkeypatch):
    monkeypatch.setattr("threatlens.collectors.cve_program.datetime", _FixedDatetime)
    gh = GitHub(); gh.add_release("cve_2026-11-16_1000Z", "2026-11-16T10:30:00Z", delta=[rec("no_cvss")])
    db.ensure_source(conn, "cve_program"); db.record_success(conn, "cve_program", NOW - timedelta(hours=2), at=NOW - timedelta(hours=2))
    r = collector(gh).run(conn, now=NOW)
    assert r.status == "ok" and r.fetched == 0 and len(gh.requests) == 1


def test_long_gap_falls_back_to_baseline(conn, monkeypatch):
    monkeypatch.setattr("threatlens.collectors.cve_program.datetime", _FixedDatetime)
    gh = GitHub(); gh.add_release("cve_2026-11-17_0100Z", "2026-11-17T01:30:00Z", delta=[rec("no_cvss")], full=[rec("v4_and_v31")])
    db.ensure_source(conn, "cve_program"); db.record_success(conn, "cve_program", NOW - timedelta(days=9), at=NOW - timedelta(days=9))
    r = collector(gh).run(conn, now=NOW)
    assert r.status == "ok" and r.added == 1
    assert any("all_CVEs_at_midnight" in str(q.url) for q in gh.requests)


def test_github_api_error_fails_the_source(conn, monkeypatch):
    monkeypatch.setattr("threatlens.http.time.sleep", lambda s: None)
    def handler(request):
        return httpx.Response(403, json={"message": "API rate limit exceeded"})
    r = collector(handler).run(conn, now=NOW)
    assert r.status == "failed" and "HTTP 403" in r.error


def test_kev_item_gets_cve_text_but_keeps_kev_title(conn, monkeypatch):
    """The precedence rule in practice: KEV's name stays, the CVE summary/score/vendor arrive."""
    from threatlens.collectors.cisa_kev import CisaKevCollector
    kev = CisaKevCollector().convert({"cveID": "CVE-2024-38795", "vendorProject": "ListingPro", "product": "ListingPro",
        "vulnerabilityName": "KEV name for the plugin flaw", "dateAdded": "2026-11-10", "shortDescription": "",
        "requiredAction": "x", "dueDate": "2026-12-01", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []})
    db.upsert_items(conn, [kev], now=NOW - timedelta(days=1))
    r = db.upsert_items(conn, [CveProgramCollector().convert(SAMPLE["titled_v31"])], now=NOW)
    row = conn.execute("SELECT * FROM items WHERE id='cve:CVE-2024-38795'").fetchone()
    assert r.updated == 1
    assert row["title"] == "KEV name for the plugin flaw" and row["title_source"] == "cisa_kev"
    assert row["summary"] and row["summary_source"] == "cve_program"
    assert row["severity_origin"] == "vendor" and row["exploited"] is True and row["type"] == "exploited_vulnerability"
    assert row["published_at"] == datetime(2024, 8, 29, 14, 8, 46, 179000, tzinfo=timezone.utc), "CVE publication date wins over KEV's date added"
    assert "summary added" in row["change_note"] and "severity unrated" in row["change_note"]


def test_registered():
    reg = load_all()
    assert reg["cve_program"] is CveProgramCollector and list(reg)[:2] == ["cisa_kev", "cve_program"]


# -- hostile and odd archives (step 20, #16) -------------------------------------

def test_inner_zip_is_capped_while_streaming_even_if_its_header_lies(monkeypatch, tmp_path):
    gh = GitHub()
    gh.add_release("cve_2026-11-17_0000Z", "2026-11-17T00:30:00Z", full=[rec("titled_v31")] * 1)
    monkeypatch.setattr("threatlens.collectors.cve_program.MAX_INNER_ZIP_BYTES", 200)
    monkeypatch.setattr("threatlens.collectors.cve_program._check_member", lambda info, limit: None)  # a lying header
    monkeypatch.setenv("THREATLENS_TMP", str(tmp_path))
    with pytest.raises(http.TooLarge, match="inner zip larger"):
        list(collector(gh)._fetch_baseline(NOW - timedelta(days=365)))
    assert not list(tmp_path.iterdir()), "the temporary folder is removed"


def test_baseline_without_an_inner_zip_reads_the_outer_one(monkeypatch):
    gh = GitHub()
    gh.add_release("cve_2026-11-17_0000Z", "2026-11-17T00:30:00Z", full=[rec("titled_v31")])
    url = next(iter(gh.assets))
    gh.assets[url] = zip_bytes([rec("titled_v31", datePublished=(NOW - timedelta(days=1)).isoformat())],
                               prefix="cves/2026/")
    got = list(collector(gh)._fetch_baseline(NOW - timedelta(days=30)))
    assert [r["cveMetadata"]["cveId"] for r in got] == ["CVE-2024-38795"]


def test_unreadable_and_id_less_records_are_skipped(tmp_path):
    path = tmp_path / "delta.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("deltaCves/CVE-2026-0001.json", b"{not json")
        z.writestr("deltaCves/CVE-2026-0002.json", json.dumps({"cveMetadata": {}}))
        z.writestr("deltaCves/CVE-2026-0003.json", json.dumps({"no": "metadata"}))
        z.writestr("deltaCves/readme.txt", b"ignored")
        z.writestr("deltaCves/CVE-2024-38795.json", json.dumps(rec("titled_v31")))
    got = list(CveProgramCollector._records_in_zip(path))
    assert [r["cveMetadata"]["cveId"] for r in got] == ["CVE-2024-38795"]


def test_odd_release_lists(monkeypatch):
    monkeypatch.setattr("threatlens.http.time.sleep", lambda s: None)
    gh = GitHub()
    gh.add_release("cve_2026-11-17_0000Z", "2026-11-17T00:30:00Z", delta=[rec("titled_v31")])
    gh.releases.insert(0, {"tag_name": "not-a-cve-tag", "published_at": "2026-11-17T05:00:00Z", "assets": []})
    got = list(collector(gh)._fetch_deltas(NOW - timedelta(days=1)))
    assert len(got) == 1, "a release with an unknown tag is ignored"

    class NotAList(GitHub):
        def __call__(self, request):
            return httpx.Response(200, json={"message": "rate limited"})
    with pytest.raises(ValueError, match="unexpected releases"):
        collector(NotAList())._releases(None)

    empty = GitHub()
    with pytest.raises(ValueError, match="no release with the full CVE list"):
        list(collector(empty)._fetch_baseline(NOW))
