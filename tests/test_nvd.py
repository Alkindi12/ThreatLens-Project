"""NVD collector: conversion from real records, paging and windows against a mock API, precedence with the vendor score."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import load_all
from threatlens.collectors.cve_program import CveProgramCollector
from threatlens.collectors.nvd import API_URL, NvdCollector, fmt, pause_seconds, windows

SAMPLE = json.loads((Path(__file__).parent / "fixtures" / "nvd_sample.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 11, 17, 9, 0, tzinfo=timezone.utc)


class Api:
    """Mock NVD API: serves `records` in pages, records the query parameters, can fail first with 403."""

    def __init__(self, records, page_size=2, fail_first=0):
        self.records, self.page_size, self.fail_first = records, page_size, fail_first
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if len(self.requests) <= self.fail_first:
            return httpx.Response(403, text="rate limited")
        if request.url.host != "services.nvd.nist.gov":
            return httpx.Response(404)
        p = request.url.params
        start = int(p.get("startIndex", 0)); per = min(int(p.get("resultsPerPage", 2000)), self.page_size)
        page = self.records[start:start + per]
        return httpx.Response(200, json={"resultsPerPage": len(page), "startIndex": start, "totalResults": len(self.records),
                                         "vulnerabilities": [{"cve": r} for r in page]})


def collector(api, sleeps=None) -> NvdCollector:
    return NvdCollector(http=httpx.Client(transport=httpx.MockTransport(api)), sleep=(sleeps.append if sleeps is not None else lambda s: None))


def recs(*keys):
    return [json.loads(json.dumps(SAMPLE[k])) for k in keys]


# -- convert -------------------------------------------------------------------

def test_convert_analyzed_record_uses_primary_metric_only():
    item = NvdCollector().convert(SAMPLE["analyzed_primary_and_secondary"])
    assert item.id == "cve:CVE-2023-4911" and item.type == "vulnerability"
    assert item.severity_score == 7.8 and item.severity_label == "high" and item.severity_origin == "nvd"
    assert item.extra["nvd_cvss_version"] == "3.1" and item.extra["nvd_cvss_vector"].startswith("CVSS:3.1/")
    assert item.extra["nvd_status"] == "Analyzed" and item.extra["cwes"] == ["CWE-122", "CWE-787"]
    assert "glibc" in item.extra["cpe_products"] and "gnu" in item.extra["cpe_vendors"]
    assert item.vendors == [] and item.products == [], "CPE machine names stay in extra"
    assert item.summary.startswith("A buffer overflow was discovered")
    assert item.title and item.sources[0].url == "https://nvd.nist.gov/vuln/detail/CVE-2023-4911"
    assert item.source_updated_at is not None


def test_convert_awaiting_analysis_has_no_nvd_score():
    item = NvdCollector().convert(SAMPLE["awaiting_secondary_only"])
    assert item.severity_score is None and item.severity_label == "unrated" and item.severity_origin is None
    assert item.extra["nvd_status"] == "Awaiting Analysis" and "nvd_cvss_vector" not in item.extra
    assert item.extra["cwes"] == ["CWE-77"] and "cpe_products" not in item.extra


def test_convert_deferred_and_rejected():
    item = NvdCollector().convert(SAMPLE["deferred"])
    assert item.extra["nvd_status"] == "Deferred" and item.severity_score is None
    rej = dict(SAMPLE["deferred"], vulnStatus="Rejected")
    assert NvdCollector().convert(rej) is None
    assert NvdCollector().convert(dict(SAMPLE["deferred"], published=None)) is None


def test_helpers(monkeypatch):
    assert fmt(datetime(2026, 11, 17, 4, 43, 13, 500000, tzinfo=timezone.utc)) == "2026-11-17T04:43:13.000+00:00"
    ws = list(windows(NOW - timedelta(days=365), NOW))
    assert len(ws) == 4 and ws[0][0] == NOW - timedelta(days=365) and ws[-1][1] == NOW
    assert all((b - a) <= timedelta(days=120) for a, b in ws)
    assert list(windows(NOW - timedelta(hours=1), NOW)) == [(NOW - timedelta(hours=1), NOW)]
    assert pause_seconds(True) < 1 < pause_seconds(False)


# -- fetch ------------------------------------------------------------------------

def test_first_run_queries_by_publication_in_120_day_windows_and_pages(conn, monkeypatch):
    monkeypatch.setenv("THREATLENS_INITIAL_LOOKBACK_DAYS", "200")
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    api = Api(recs("analyzed_primary_and_secondary", "awaiting_secondary_only", "deferred"), page_size=2)
    sleeps = []
    r = collector(api, sleeps).run(conn, now=NOW)
    assert r.status == "ok", r.error
    assert (r.fetched, r.added) == (6, 3), "two windows return the same 3 records; duplicates merge, counts per id"
    params = [dict(q.url.params) for q in api.requests]
    assert all("pubStartDate" in p and "apiKey" not in q.headers for p, q in zip(params, api.requests))
    assert params[0]["startIndex"] == "0" and params[1]["startIndex"] == "2", "second page of the first window"
    # 200 days = two windows; the mock returns the same 3 records for both, so page sequence repeats
    assert len(api.requests) == 4 and len({p["pubStartDate"] for p in params}) == 2
    assert sleeps == [6.5] * 3, "anonymous pause between every request after the first"


def test_normal_run_queries_by_last_modified_with_key(conn, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "secret-key")
    db.ensure_source(conn, "nvd"); db.record_success(conn, "nvd", NOW - timedelta(hours=2), at=NOW - timedelta(hours=2))
    api = Api(recs("modified_v31"))
    sleeps = []
    r = collector(api, sleeps).run(conn, now=NOW)
    assert r.status == "ok" and r.added == 1
    q = api.requests[0]
    assert q.headers["apiKey"] == "secret-key"
    assert q.url.params["lastModStartDate"] == fmt(NOW - timedelta(hours=2)) and "pubStartDate" not in q.url.params
    assert sleeps == []


def test_403_is_retried_then_succeeds(conn, monkeypatch):
    monkeypatch.setattr("threatlens.http.time.sleep", lambda s: None)
    db.ensure_source(conn, "nvd"); db.record_success(conn, "nvd", NOW - timedelta(hours=2), at=NOW - timedelta(hours=2))
    api = Api(recs("modified_v31"), fail_first=2)
    r = collector(api).run(conn, now=NOW)
    assert r.status == "ok" and r.added == 1 and len(api.requests) == 3


def test_bad_response_fails_the_source(conn):
    db.ensure_source(conn, "nvd"); db.record_success(conn, "nvd", NOW - timedelta(hours=2), at=NOW - timedelta(hours=2))
    r = collector(lambda req: httpx.Response(200, json={"message": "maintenance"})).run(conn, now=NOW)
    assert r.status == "failed" and "no 'vulnerabilities' list" in r.error


def test_long_gap_falls_back_to_publication_query(conn):
    db.ensure_source(conn, "nvd"); db.record_success(conn, "nvd", NOW - timedelta(days=200), at=NOW - timedelta(days=200))
    api = Api(recs("deferred"))
    r = collector(api).run(conn, now=NOW)
    assert r.status == "ok" and "pubStartDate" in api.requests[0].url.params


# -- precedence with the vendor score ----------------------------------------------

def test_vendor_score_kept_and_unrated_filled(conn):
    cve_prog = CveProgramCollector()
    vendor_item = cve_prog.convert(json.loads((Path(__file__).parent / "fixtures" / "cve_program_sample.json").read_text())["titled_v31"])
    assert vendor_item.severity_origin == "vendor"
    # 1) vendor score exists, NVD has a different one -> vendor stays
    nvd_item = NvdCollector().convert(dict(SAMPLE["modified_v31"], id=vendor_item.identifiers[0]))
    db.upsert_items(conn, [vendor_item], now=NOW)
    r = db.upsert_items(conn, [nvd_item], now=NOW + timedelta(hours=1))
    row = conn.execute("SELECT * FROM items WHERE id=%s", (vendor_item.id,)).fetchone()
    assert float(row["severity_score"]) == vendor_item.severity_score and row["severity_origin"] == "vendor"
    assert row["title_source"] == "cve_program", "NVD's text rank is lower; title untouched"
    assert row["extra"]["nvd_status"] == "Modified" and row["extra"]["cpe_products"]
    assert "source added: nvd" in row["change_note"] and "severity" not in row["change_note"]
    # 2) unrated item -> NVD fills it
    unrated = cve_prog.convert(json.loads((Path(__file__).parent / "fixtures" / "cve_program_sample.json").read_text())["no_cvss"])
    db.upsert_items(conn, [unrated], now=NOW)
    nvd2 = NvdCollector().convert(dict(SAMPLE["analyzed_primary_and_secondary"], id=unrated.identifiers[0]))
    r = db.upsert_items(conn, [nvd2], now=NOW + timedelta(hours=2))
    row = conn.execute("SELECT * FROM items WHERE id=%s", (unrated.id,)).fetchone()
    assert r.updated == 1 and float(row["severity_score"]) == 7.8 and row["severity_origin"] == "nvd"
    assert "severity unrated → 7.8 (nvd)" in row["change_note"]


def test_status_churn_is_silent_but_score_arrival_is_not(conn):
    first = NvdCollector().convert(dict(SAMPLE["awaiting_secondary_only"]))
    db.upsert_items(conn, [first], now=NOW)
    later = dict(SAMPLE["awaiting_secondary_only"], vulnStatus="Undergoing Analysis")
    r = db.upsert_items(conn, [NvdCollector().convert(later)], now=NOW + timedelta(hours=1))
    row = conn.execute("SELECT * FROM items WHERE id=%s", (first.id,)).fetchone()
    assert r.unchanged == 1 and row["extra"]["nvd_status"] == "Undergoing Analysis" and row["last_changed_at"] == NOW
    analyzed = dict(SAMPLE["analyzed_primary_and_secondary"], id=first.identifiers[0], vulnStatus="Analyzed")
    r = db.upsert_items(conn, [NvdCollector().convert(analyzed)], now=NOW + timedelta(hours=2))
    row = conn.execute("SELECT * FROM items WHERE id=%s", (first.id,)).fetchone()
    assert r.updated == 1 and "severity unrated → 7.8 (nvd)" in row["change_note"] and "nvd_status" not in row["change_note"]


def test_registered():
    assert list(load_all())[:3] == ["cisa_kev", "cve_program", "nvd"] and load_all()["nvd"] is NvdCollector
