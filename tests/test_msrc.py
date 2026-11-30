"""MSRC collector: helpers, document scheduling, full run on a trimmed real November 2026 release."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import load_all
from threatlens.collectors.msrc import (
    MsrcCollector, cna, is_exploited, ms_severity, parse_ts, plain,
)
from threatlens.model import Item, ItemType, SourceRef, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)
OWN_EXPLOITED, OWN_CRITICAL, OWN_PLAIN = "CVE-2026-124194", "CVE-2026-109459", "CVE-2026-118742"
CHROME, LINUX_PKG = "CVE-2026-118309", "CVE-2025-71450"


def nov() -> dict:
    return json.loads((FIX / "msrc_2026-Nov_sample.json").read_text(encoding="utf-8"))


def updates() -> dict:
    return json.loads((FIX / "msrc_updates_sample.json").read_text(encoding="utf-8"))


def vuln(cve: str) -> dict:
    return next(v for v in nov()["Vulnerability"] if v["CVE"] == cve)


class Api:
    """Mock MSRC API: /updates and /cvrf/{id}; `docs` maps id -> body (dict) or status code (int)."""

    def __init__(self, docs: dict | None = None, listing: dict | None = None):
        empty_oct = {"DocumentTitle": "October 2026 Security Updates", "ProductTree": {}, "Vulnerability": []}
        self.docs = docs if docs is not None else {"2026-Nov": nov(), "2026-Oct": empty_oct}
        self.listing = listing if listing is not None else updates()
        self.paths: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.paths.append(path)
        assert request.headers["Accept"] == "application/json"
        if path.endswith("/updates"):
            return httpx.Response(200, json=self.listing)
        doc = path.rsplit("/", 1)[-1]
        body = self.docs.get(doc, 404)
        return httpx.Response(body, json={}) if isinstance(body, int) else httpx.Response(200, json=body)

    def doc_requests(self) -> list[str]:
        return [p.rsplit("/", 1)[-1] for p in self.paths if "/cvrf/" in p and not p.endswith("/updates")]


class FrozenMsrc(MsrcCollector):
    """fetch() reads the clock; tests pin it to the run's `now`."""
    clock = T0


def collector(api: Api, at: datetime = T0) -> FrozenMsrc:
    FrozenMsrc.clock = at
    return FrozenMsrc(http=httpx.Client(transport=httpx.MockTransport(api)))


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return FrozenMsrc.clock
    monkeypatch.setattr("threatlens.collectors.msrc.datetime", Clock)


def stored(conn, iid: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM items WHERE id = %s", (iid,))
        return cur.fetchone()


def cve_program_item(cve: str, score: float = 5.0) -> Item:
    return Item(
        id=item_id(cve=cve), type=ItemType.VULNERABILITY, title=f"{cve} CVE Program title", summary="CNA text",
        identifiers=[cve], published_at=datetime(2026, 11, 5, tzinfo=timezone.utc),
        severity_score=score, severity_label="medium", severity_origin="nvd",
        sources=[SourceRef(source="cve_program", url=f"https://www.cve.org/CVERecord?id={cve}",
                           fetched_at=datetime(2026, 11, 5, tzinfo=timezone.utc))],
    )


# -- helpers -------------------------------------------------------------------

def test_helpers_on_real_records():
    assert parse_ts("0001-01-01T00:00:00") is None
    assert parse_ts("2026-11-10T08:00:00") == datetime(2026, 11, 10, 8, tzinfo=timezone.utc)
    assert plain("<p>a &amp; <strong>b</strong></p>\n") == "a & b"
    assert cna(vuln(OWN_PLAIN)) == "Microsoft" and cna(vuln(CHROME)) == "Chrome" and cna(vuln(LINUX_PKG)) == "VulnCheck"
    assert is_exploited(vuln(OWN_EXPLOITED)) and not is_exploited(vuln(OWN_CRITICAL))
    assert ms_severity(vuln(OWN_CRITICAL)) == "Critical" and ms_severity(vuln(OWN_EXPLOITED)) == "Moderate"


def test_registered_before_epss():
    reg = load_all()
    names = list(reg)
    assert reg["msrc"] is MsrcCollector and names.index("nvd") < names.index("msrc") < names.index("epss")


# -- scheduling ------------------------------------------------------------------

def test_due_documents_window_and_refresh():
    c = MsrcCollector()
    listing = updates()["value"] + [{"ID": "2026-Jun", "InitialReleaseDate": "2026-06-09T07:00:00Z"}]
    first = [u["ID"] for u in c.due_documents(listing, {}, T0)]
    assert first == ["2026-Jun", "2026-Oct", "2026-Nov"], "12-month window, oldest first; 2025-Nov is 371 days old"

    def at(hours_ago):
        return {"fetched_at": (T0 - timedelta(hours=hours_ago)).isoformat(), "sha256": "x"}
    cursor = {"2026-Jun": at(25), "2026-Oct": at(25), "2026-Nov": at(23)}
    assert [u["ID"] for u in c.due_documents(listing, cursor, T0)] == ["2026-Oct"], "recent: daily; older: weekly"
    cursor["2026-Jun"] = at(24 * 7)
    assert [u["ID"] for u in c.due_documents(listing, cursor, T0)] == ["2026-Jun", "2026-Oct"]


# -- full run ------------------------------------------------------------------

def test_first_run(conn):
    db.upsert_items(conn, [cve_program_item(CHROME, 8.8), cve_program_item(OWN_PLAIN, 7.0)], now=T0 - timedelta(days=1))
    api = Api()
    report = collector(api).run(conn, now=T0)
    assert report.status == "ok", report.error
    assert api.doc_requests() == ["2026-Oct", "2026-Nov"]
    assert report.info["third_party_not_stored"] == 1 and report.info["documents_due"] == ["2026-Oct", "2026-Nov"]

    ex = stored(conn, item_id(cve=OWN_EXPLOITED))
    assert ex["type"] == "exploited_vulnerability" and ex["exploited"] and ex["exploited_since"] is None
    assert ex["title"] == "Microsoft Outlook Spoofing Vulnerability" and ex["title_source"] == "msrc"
    assert ex["summary"].startswith("Product ui does not warn user") and "<p>" not in ex["summary"]
    assert float(ex["severity_score"]) == 6.5 and ex["severity_label"] == "medium" and ex["severity_origin"] == "vendor"
    assert ex["vendors"] == ["Microsoft"] and ex["products"] == ["Microsoft Office Outlook"]
    assert ex["published_at"] == datetime(2026, 11, 10, 8, tzinfo=timezone.utc)
    assert ex["extra"] == {"msrc_release": "2026-Nov", "msrc_severity": "Moderate", "msrc_exploited": True}
    assert ex["sources"][0]["url"] == f"https://msrc.microsoft.com/update-guide/vulnerability/{OWN_EXPLOITED}"

    own = stored(conn, item_id(cve=OWN_PLAIN))  # stored before by the CVE Program: MSRC outranks its text and score
    assert own["title"] == "Azure Front Door Elevation of Privilege Vulnerability"
    assert float(own["severity_score"]) == 8.6 and own["severity_origin"] == "vendor"
    assert [s["source"] for s in own["sources"]] == ["cve_program", "msrc"]

    chrome = stored(conn, item_id(cve=CHROME))  # third-party: link and month only
    assert chrome["title"] == f"{CHROME} CVE Program title" and chrome["summary"] == "CNA text"
    assert float(chrome["severity_score"]) == 8.8 and chrome["severity_origin"] == "nvd"
    assert chrome["published_at"] == datetime(2026, 11, 5, tzinfo=timezone.utc)
    assert chrome["vendors"] == [] and chrome["extra"]["msrc_release"] == "2026-Nov"
    assert chrome["change_note"] == "source added: msrc"
    assert stored(conn, item_id(cve=LINUX_PKG)) is None, "third-party CVEs never create items"

    rel = stored(conn, "advisory:MSRC-2026-NOV")
    assert rel["type"] == "patch" and rel["title"] == "Microsoft November 2026 security updates"
    assert rel["summary"] == ("3 Microsoft fixes: 1 rated critical by Microsoft, 1 already exploited. "
                              "Also 2 fixes for third-party components (Azure Linux, Edge and others).")
    assert rel["identifiers"] == sorted([OWN_EXPLOITED, OWN_CRITICAL, OWN_PLAIN])
    assert float(rel["severity_score"]) == 8.6 and rel["exploited"]
    assert rel["published_at"] == datetime(2026, 11, 10, 8, tzinfo=timezone.utc)
    assert rel["sources"][0]["url"] == "https://msrc.microsoft.com/update-guide/releaseNote/2026-Nov"
    oct_rel = stored(conn, "advisory:MSRC-2026-OCT")
    assert oct_rel["summary"].startswith("0 Microsoft fixes") and oct_rel["severity_label"] == "unrated"

    cursor = db.get_source_state(conn, "msrc")["cursor"]
    assert set(cursor) == {"2026-Oct", "2026-Nov"} and cursor["2026-Nov"]["fetched_at"] == T0.isoformat()


def test_later_runs_skip_fresh_and_unchanged_documents(conn):
    api = Api()
    collector(api).run(conn, now=T0)
    n = len(api.doc_requests())

    report = collector(api, T0 + timedelta(hours=2)).run(conn, now=T0 + timedelta(hours=2))
    assert report.status == "ok" and report.fetched == 0 and len(api.doc_requests()) == n, "fresh: list only"

    later = T0 + timedelta(hours=25)
    report = collector(api, later).run(conn, now=later)
    assert report.status == "ok" and len(api.doc_requests()) == n + 2
    assert report.info["documents_unchanged"] == ["2026-Oct", "2026-Nov"] and report.fetched == 0
    assert db.get_source_state(conn, "msrc")["cursor"]["2026-Nov"]["fetched_at"] == later.isoformat()


def test_changed_document_is_parsed_again(conn):
    api = Api()
    collector(api).run(conn, now=T0)
    doc = nov()
    doc["Vulnerability"] = [v for v in doc["Vulnerability"] if v["CVE"] != OWN_PLAIN]
    for t in next(v for v in doc["Vulnerability"] if v["CVE"] == OWN_CRITICAL)["Threats"]:
        if t["Type"] == 1:
            t["Description"]["Value"] = "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"
    api.docs["2026-Nov"] = doc
    later = T0 + timedelta(hours=25)
    report = collector(api, later).run(conn, now=later)
    assert report.status == "ok" and report.info["documents_unchanged"] == ["2026-Oct"]
    crit = stored(conn, item_id(cve=OWN_CRITICAL))
    assert crit["exploited"] and "exploited: no → yes" in crit["change_note"]
    rel = stored(conn, "advisory:MSRC-2026-NOV")
    assert rel["summary"].startswith("2 Microsoft fixes: 1 rated critical by Microsoft, 2 already exploited.")
    assert OWN_PLAIN in rel["identifiers"], "lists are never shrunk"


def test_document_error_fails_run_and_keeps_cursor(conn):
    api = Api(docs={"2026-Oct": 404, "2026-Nov": nov()})
    report = collector(api).run(conn, now=T0)
    assert report.status == "failed" and "404" in report.error
    state = db.get_source_state(conn, "msrc")
    assert state["cursor"] == {} and state["consecutive_failures"] == 1, "everything is fetched again next run"


def test_bad_listing_fails(conn):
    report = collector(Api(listing={"unexpected": True})).run(conn, now=T0)
    assert report.status == "failed" and "value" in report.error


def test_linked_third_party_cves_are_skipped_unless_newly_exploited(conn):
    db.upsert_items(conn, [cve_program_item(CHROME, 8.8)], now=T0 - timedelta(days=1))
    api = Api()
    collector(api).run(conn, now=T0)
    assert stored(conn, item_id(cve=CHROME))["change_note"] == "source added: msrc"

    doc = nov()
    doc["DocumentTitle"] = "November 2026 Security Updates (rev)"  # new bytes, so the document is parsed again
    api.docs["2026-Nov"] = doc
    later = T0 + timedelta(hours=25)
    report = collector(api, later).run(conn, now=later)
    assert report.info["third_party_already_linked"] == 1

    chrome = next(v for v in doc["Vulnerability"] if v["CVE"] == CHROME)
    chrome["Threats"] = [t for t in chrome["Threats"] if t["Type"] != 1] + [
        {"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:N/A"}}]
    api.docs["2026-Nov"] = doc
    latest = later + timedelta(hours=25)
    report = collector(api, latest).run(conn, now=latest)
    assert report.info["third_party_already_linked"] == 0
    assert stored(conn, item_id(cve=CHROME))["exploited"]
