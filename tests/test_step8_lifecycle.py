"""Stage 2 step 8: CVEs rejected after they were stored, and entries CISA removes from KEV."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from threatlens import db
from threatlens.collectors.cisa_kev import MAX_REMOVALS, CisaKevCollector
from threatlens.collectors.cve_program import CveProgramCollector
from threatlens.collectors.nvd import NvdCollector
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.publish import export

T0 = datetime(2026, 11, 25, 9, 0, tzinfo=timezone.utc)
CVE_SAMPLE = json.loads((Path(__file__).parent / "fixtures" / "cve_program_sample.json").read_text(encoding="utf-8"))
NVD_SAMPLE = json.loads((Path(__file__).parent / "fixtures" / "nvd_sample.json").read_text(encoding="utf-8"))


def cve(n: int, *, source="cve_program", exploited=False, extra=None) -> Item:
    c = f"CVE-2026-{n:05d}"
    return Item(id=item_id(cve=c), type=ItemType.EXPLOITED_VULNERABILITY if exploited else ItemType.VULNERABILITY,
                title=f"{c} title", identifiers=[c], published_at=T0 - timedelta(days=3), exploited=exploited,
                exploited_since=(T0 - timedelta(days=3)).date() if exploited else None, extra=extra or {},
                sources=[SourceRef(source=source, url=f"https://example.org/{c}", fetched_at=T0 - timedelta(days=3))])


def row(conn, id_):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM items WHERE id = %s", (id_,))
        return cur.fetchone()


# -- REJECTED ----------------------------------------------------------------------

def test_mark_and_unmark_rejected(conn):
    db.upsert_items(conn, [cve(1), cve(2)], now=T0 - timedelta(days=3))
    assert db.mark_rejected(conn, ["cve:CVE-2026-00001", "cve:CVE-2026-99999"], now=T0, by="cve_program") == ["cve:CVE-2026-00001"]
    r = row(conn, "cve:CVE-2026-00001")
    assert r["extra"]["cve_state"] == "REJECTED" and r["change_note"] == "rejected by the CVE Program" and r["last_changed_at"] == T0
    assert db.mark_rejected(conn, ["cve:CVE-2026-00001"], now=T0 + timedelta(hours=1), by="nvd") == [], "once"
    assert db.stored_rejected(conn) == {"cve:CVE-2026-00001"}
    assert db.unmark_rejected(conn, ["cve:CVE-2026-00001", "cve:CVE-2026-00002"], now=T0 + timedelta(days=1)) == ["cve:CVE-2026-00001"]
    r = row(conn, "cve:CVE-2026-00001")
    assert "cve_state" not in r["extra"] and "no longer rejected" in r["change_note"]


def test_collectors_collect_rejected_ids_and_cve_program_notices_republication():
    c = CveProgramCollector()
    assert c.convert(CVE_SAMPLE["rejected"]) is None
    assert c.rejected == {item_id(cve=CVE_SAMPLE["rejected"]["cveMetadata"]["cveId"])}
    published = json.loads(json.dumps(CVE_SAMPLE["titled_v31"]))
    pid = item_id(cve=published["cveMetadata"]["cveId"])
    c._stored_rejected = {pid}
    assert c.convert(published) is not None and c.published_again == {pid}
    n = NvdCollector()
    rej = dict(NVD_SAMPLE["deferred"], vulnStatus="Rejected")
    assert n.convert(rej) is None and n.rejected == {item_id(cve=rej["id"])}


def test_a_rejected_cve_leaves_the_feed_but_stays_in_the_archive(conn, tmp_path):
    db.upsert_items(conn, [cve(1), cve(2)], now=T0 - timedelta(days=3))
    export(conn, tmp_path / "data", now=T0 - timedelta(days=1))
    db.mark_rejected(conn, ["cve:CVE-2026-00001"], now=T0, by="cve_program")
    conn.commit()
    export(conn, tmp_path / "data", now=T0)
    index = json.loads((tmp_path / "data" / "index.json").read_text())
    assert {c["id"] for c in index["items"]} == {"cve:CVE-2026-00002"}
    month = json.loads(next((tmp_path / "data" / "months").glob("*.json")).read_text())
    kept = next(i for i in month["items"] if i["id"] == "cve:CVE-2026-00001")
    assert kept["extra"]["cve_state"] == "REJECTED", "the full record stays in the month archive"


# -- KEV removals -------------------------------------------------------------------

def kev_feed(cves):
    entries = [{"cveID": c, "vendorProject": "V", "product": "P", "vulnerabilityName": f"{c} name", "dateAdded": "2026-11-20",
                "shortDescription": "d", "dueDate": "2026-12-11", "knownRansomwareCampaignUse": "Unknown", "notes": ""} for c in cves]
    body = {"title": "KEV", "count": len(entries), "vulnerabilities": entries}
    return CisaKevCollector(http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=body))))


def ids(*ns):
    return [f"CVE-2026-{n:05d}" for n in ns]


def test_kev_removal_clears_exploited_with_a_note(conn):
    assert kev_feed(ids(*range(1, 31))).run(conn, now=T0 - timedelta(days=1), force=True).status == "ok"
    r = kev_feed(ids(*range(1, 30))).run(conn, now=T0, force=True)          # CVE 30 removed by CISA
    assert r.status == "ok" and r.kev_removed == 1 and "cve:CVE-2026-00030: removed from CISA KEV" in r.changes
    gone = row(conn, "cve:CVE-2026-00030")
    assert gone["exploited"] is False and gone["type"] == "vulnerability" and gone["exploited_since"] is None
    assert gone["extra"]["kev_removed"] == "2026-11-25" and gone["change_note"].startswith("removed from CISA KEV")
    assert row(conn, "cve:CVE-2026-00029")["exploited"] is True
    assert kev_feed(ids(*range(1, 30))).run(conn, now=T0 + timedelta(hours=1), force=True).kev_removed == 0, "once"


def test_microsofts_own_evidence_keeps_it_exploited(conn):
    kev_feed(ids(*range(1, 31))).run(conn, now=T0 - timedelta(days=1), force=True)
    db.upsert_items(conn, [cve(30, source="msrc", exploited=True, extra={"msrc_exploited": True})], now=T0 - timedelta(hours=2))
    conn.commit()
    assert kev_feed(ids(*range(1, 30))).run(conn, now=T0, force=True).kev_removed == 0
    assert row(conn, "cve:CVE-2026-00030")["exploited"] is True


def test_a_broken_feed_never_wipes_the_exploited_list(conn):
    kev_feed(ids(*range(1, 101))).run(conn, now=T0 - timedelta(days=1), force=True)
    many = kev_feed(ids(*range(1, 101 - MAX_REMOVALS - 1))).run(conn, now=T0, force=True)     # 11 gone at once
    assert many.status == "ok" and many.kev_removed == 0 and any("refused" in w for w in many.warnings)
    short = kev_feed(ids(1, 2, 3)).run(conn, now=T0 + timedelta(hours=1), force=True)
    assert short.kev_removed == 0 and any("refused" in w for w in short.warnings)
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM items WHERE exploited")
        assert cur.fetchone()["n"] == 100
