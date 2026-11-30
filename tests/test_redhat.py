"""Red Hat collector: featured rule, CVE linking, paging, time filter, remembered documents, failures."""
import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from threatlens import db
from threatlens.collectors import load_all
from threatlens.collectors import redhat as rh
from threatlens.collectors.redhat import RedHatCollector, _max_cvss, _product_names, is_featured
from threatlens.model import Item, ItemType, SourceRef, item_id

FIX = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)
CRIT, IMP, MOD, LOW = "RHSA-2026:100120", "RHSA-2026:99825", "RHSA-2026:86706", "RHSA-2026:99643"
CVE_CRIT, CVE_SHARED, CVE_LOW = "CVE-2026-42784", "CVE-2026-89425", "CVE-2026-6276"


def listing() -> list[dict]:
    return json.loads((FIX / "redhat_list_sample.json").read_text(encoding="utf-8"))


def crit_doc() -> dict:
    return json.loads((FIX / "redhat_RHSA-2026_100120_sample.json").read_text(encoding="utf-8"))


def imp_doc() -> dict:
    d = copy.deepcopy(crit_doc())
    d["document"]["title"] = "Red Hat Security Advisory: Important: libxml2 security update"
    d["document"]["notes"][0]["text"] = "An update for libxml2 is now available."
    for v in d["vulnerabilities"]:
        v["scores"] = [{"cvss_v3": {"baseScore": 8.1}}]
    return d


class Api:
    def __init__(self, rows=None, docs=None, per_page=None):
        self.rows = rows if rows is not None else listing()
        self.docs = docs if docs is not None else {CRIT: crit_doc(), IMP: imp_doc()}
        self.list_params: list[dict] = []
        self.doc_requests: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/csaf.json"):
            q = dict(request.url.params)
            self.list_params.append(q)
            if isinstance(self.rows, dict):
                return httpx.Response(200, json=self.rows)
            size, page = int(q["per_page"]), int(q["page"])
            return httpx.Response(200, json=self.rows[(page - 1) * size: page * size])
        rhsa = path.rsplit("/", 1)[-1].removesuffix(".json")
        self.doc_requests.append(rhsa)
        body = self.docs.get(rhsa, 404)
        return httpx.Response(body, json={}) if isinstance(body, int) else httpx.Response(200, json=body)


def collector(api: Api) -> RedHatCollector:
    return RedHatCollector(http=httpx.Client(transport=httpx.MockTransport(api)))


def cve_item(cve: str, exploited: bool = False) -> Item:
    t = datetime(2026, 11, 1, tzinfo=timezone.utc)
    return Item(
        id=item_id(cve=cve), type=ItemType.EXPLOITED_VULNERABILITY if exploited else ItemType.VULNERABILITY,
        title=f"{cve} CNA title", summary="CNA text", identifiers=[cve], published_at=t, exploited=exploited,
        severity_score=9.1, severity_label="critical", severity_origin="vendor",
        sources=[SourceRef(source="cve_program", url=f"https://www.cve.org/CVERecord?id={cve}", fetched_at=t)],
    )


def stored(conn, iid: str) -> dict | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM items WHERE id = %s", (iid,))
        return cur.fetchone()


@pytest.fixture
def seeded(conn):
    db.upsert_items(conn, [cve_item(CVE_CRIT), cve_item(CVE_SHARED, exploited=True), cve_item(CVE_LOW)],
                    now=T0 - timedelta(days=1))
    return conn


# -- helpers -------------------------------------------------------------------

def test_featured_rule():
    rows = {r["RHSA"]: r for r in listing()}
    exploited = {f"cve:{CVE_SHARED}"}
    assert is_featured(rows[CRIT], set()), "critical always"
    assert is_featured(rows[IMP], exploited) and not is_featured(rows[IMP], set()), "important only with an exploited CVE"
    assert not is_featured(rows[MOD], exploited), "moderate never, even with an exploited CVE"
    assert not is_featured(rows[LOW], exploited)


def test_document_helpers():
    assert _product_names(crit_doc()["product_tree"])[0].startswith("Red Hat Satellite")
    assert _max_cvss(crit_doc()) == 7.5 and _max_cvss({"vulnerabilities": []}) is None


def test_registered_before_epss():
    names = list(load_all())
    assert names.index("msrc") < names.index("redhat") < names.index("epss") and load_all()["redhat"] is RedHatCollector


# -- full run ------------------------------------------------------------------

def test_first_run(seeded):
    conn, api = seeded, Api()
    report = collector(api).run(conn, now=T0)
    assert report.status == "ok", report.error
    assert api.list_params[0] == {"after": "2025-11-16", "per_page": "1000", "page": "1"}
    assert sorted(api.doc_requests) == sorted([CRIT, IMP]), "only featured advisories are downloaded"
    assert report.info["advisories"] == 4 and report.info["featured"] == 2
    assert report.info["cves_linked"] == 3 and report.info["cves_not_stored"] == 19 + 1 + 1, "distinct: 19 from CRIT, 1 from IMP, 1 from MOD"

    adv = stored(conn, f"advisory:{CRIT}")
    assert adv["type"] == "patch" and adv["title"] == "Red Hat: Satellite 6.19.6 Async Update"
    assert adv["summary"].startswith("A new release is now available for Red Hat Satellite 6.19 for RHEL 9.")
    assert float(adv["severity_score"]) == 7.5 and adv["severity_label"] == "high" and adv["severity_origin"] == "vendor"
    assert adv["identifiers"][:2] == [CRIT, CVE_CRIT] and len(adv["identifiers"]) == 21
    assert adv["published_at"] == datetime(2026, 11, 13, 14, 45, 23, tzinfo=timezone.utc)
    assert adv["vendors"] == ["Red Hat"] and adv["products"] and not adv["exploited"]
    assert adv["sources"][0]["url"] == f"https://access.redhat.com/errata/{CRIT}"
    assert adv["extra"] == {"redhat_severity": "critical"}

    imp = stored(conn, f"advisory:{IMP}")
    assert imp["exploited"] and imp["title"] == "Red Hat: Important: libxml2 security update"
    assert stored(conn, f"advisory:{MOD}") is None and stored(conn, f"advisory:{LOW}") is None

    cve = stored(conn, item_id(cve=CVE_CRIT))  # linked, never rewritten
    assert cve["title"] == f"{CVE_CRIT} CNA title" and cve["summary"] == "CNA text"
    assert float(cve["severity_score"]) == 9.1 and cve["published_at"] == datetime(2026, 11, 1, tzinfo=timezone.utc)
    assert cve["change_note"] == "source added: redhat" and cve["extra"] == {"redhat_fix_available": True}
    assert cve["sources"][-1]["url"] == f"https://access.redhat.com/security/cve/{CVE_CRIT}"
    assert stored(conn, item_id(cve="CVE-2026-61845")) is None, "Red Hat never creates CVE items"
    assert set(db.get_source_state(conn, "redhat")["cursor"]["featured_done"]) == {CRIT, IMP}


def test_rerun_does_not_download_documents_again(seeded):
    conn, api = seeded, Api()
    first = datetime(2026, 11, 13, 16, 0, tzinfo=timezone.utc)  # just after CRIT was released
    collector(api).run(conn, now=first)
    report = collector(api).run(conn, now=first + timedelta(hours=1))
    # the 3-day overlap: the second run asks again from (first run - 3 days), minus a day for the date-only filter
    assert api.list_params[-1]["after"] == "2026-11-09"
    assert report.status == "ok" and report.info["advisories"] == 3, "CRIT, IMP and LOW are re-read"
    assert len(api.doc_requests) == 2 and report.info["featured_already_done"] == 2
    assert report.updated == 0 and report.added == 0


def test_paging(seeded, monkeypatch):
    monkeypatch.setattr(rh, "PER_PAGE", 2)
    api = Api()
    report = collector(api).run(seeded, now=T0)
    assert report.status == "ok" and [p["page"] for p in api.list_params] == ["1", "2", "3"]
    assert report.info["advisories"] == 4


def test_time_filter(seeded):
    db.ensure_source(seeded, "redhat", interval_minutes=60)
    db.record_success(seeded, "redhat", datetime(2026, 11, 12, 20, 0, tzinfo=timezone.utc), at=T0 - timedelta(hours=2))
    report = collector(Api()).run(seeded, now=T0)
    assert report.info["advisories"] == 2, "only CRIT (13 Nov) and IMP (12 Nov 22:53); LOW at 17:17 and MOD in Oct are older"


def test_title_is_not_prefixed_twice(seeded):
    doc = imp_doc()
    doc["document"]["title"] = "Red Hat Security Advisory: Red Hat OpenStack Platform 17.1 security update"
    collector(Api(docs={CRIT: crit_doc(), IMP: doc})).run(seeded, now=T0)
    assert stored(seeded, f"advisory:{IMP}")["title"] == "Red Hat OpenStack Platform 17.1 security update"


def test_static_copy_when_api_refuses(seeded):
    api = Api(docs={CRIT: crit_doc(), IMP: 413, "rhsa-2026_99825": imp_doc()})
    report = collector(api).run(seeded, now=T0)
    assert report.status == "ok" and "documents_missing" not in report.info
    assert IMP in api.doc_requests and "rhsa-2026_99825" in api.doc_requests
    assert stored(seeded, f"advisory:{IMP}")["title"] == "Red Hat: Important: libxml2 security update"


def test_missing_document_falls_back_to_list_data_and_is_retried(seeded):
    api = Api(docs={CRIT: crit_doc(), IMP: 413})
    report = collector(api).run(seeded, now=T0)
    assert report.status == "ok" and report.info["documents_missing"] == [IMP]
    imp = stored(seeded, f"advisory:{IMP}")
    assert imp["title"] == f"Red Hat: Important update {IMP} fixing 2 CVEs" and imp["exploited"]
    assert imp["severity_label"] == "high" and imp["severity_score"] is None and imp["severity_origin"] == "vendor"
    assert "not available" in imp["summary"] and imp["products"] == []
    assert set(db.get_source_state(seeded, "redhat")["cursor"]["featured_done"]) == {CRIT}, "IMP is tried again"


def test_server_error_on_document_still_completes(seeded, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    report = collector(Api(docs={CRIT: crit_doc(), IMP: 503, "rhsa-2026_99825": 503})).run(seeded, now=T0)
    assert report.status == "ok" and report.info["documents_missing"] == [IMP], "an outage costs text, not the run"


def test_bad_listing_fails(seeded):
    report = collector(Api(rows={"error": "x"})).run(seeded, now=T0)
    assert report.status == "failed" and "expected a list" in report.error


def test_already_linked_cves_cost_no_writes(seeded):
    conn = seeded
    first = datetime(2026, 11, 13, 16, 0, tzinfo=timezone.utc)
    collector(Api()).run(conn, now=first)
    later_adv = dict(listing()[2], RHSA="RHSA-2026:99999", released_on="2026-11-13T18:00:00Z")  # moderate, names CVE_SHARED
    report = collector(Api(rows=listing() + [later_adv])).run(conn, now=first + timedelta(hours=3))
    assert report.status == "ok" and report.info["cves_linked"] == 0 and report.info["cves_already_linked"] >= 2
    assert report.updated == 0 and report.added == 0


def test_lookup_returns_only_asked_ids(seeded):
    got = db.lookup(seeded, [f"cve:{CVE_SHARED}", "cve:CVE-1999-0001", f"cve:{CVE_SHARED}"], "redhat")
    assert got == {f"cve:{CVE_SHARED}": db.Stored(exploited=True, has_source=False)}
    assert db.lookup(seeded, [], "redhat") == {}
