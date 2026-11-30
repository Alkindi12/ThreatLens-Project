"""Retention (issue #24): what is removed, what is always kept, the published-manifest gate,
retired ids ignored by collectors, revival of exploited items, and the archive surviving exports."""
import contextlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from threatlens import db, retention
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.publish import export

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
OLD = NOW - timedelta(days=200)         # published and last changed long ago


def cve(n: int, published: datetime, *, source="cve_program", exploited=False, summary=None, vendors=None,
        epss=None, title=None) -> Item:
    c = f"CVE-2026-{n:05d}"
    return Item(
        id=item_id(cve=c), type=ItemType.EXPLOITED_VULNERABILITY if exploited else ItemType.VULNERABILITY,
        title=title or f"{c} title", summary=summary if summary is not None else f"{c} summary", identifiers=[c],
        published_at=published, exploited=exploited, vendors=vendors or [], exploit_probability=epss,
        sources=[SourceRef(source=source, url=f"https://example.org/{source}/{c}", fetched_at=published)],
    )


def ids(conn) -> set[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM items")
        return {r["id"] for r in cur.fetchall()}


def retired(conn) -> set[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM retired_items")
        return {r["id"] for r in cur.fetchall()}


def month_doc(site, month):
    return {i["id"]: i for i in json.loads((site / "months" / f"{month}.json").read_bytes())["items"]}


@pytest.fixture
def site(tmp_path):
    return tmp_path / "data"


@pytest.fixture
def published(conn, site):
    """Old items written at OLD, exported (= published) a day later."""
    def make(items, *, at=OLD):
        db.upsert_items(conn, items, now=at)
        export(conn, site, now=at + timedelta(days=1))
        return site / "manifest.json"
    return make


def test_removes_only_old_unchanged_archived_items(conn, published):
    manifest = published([cve(1, OLD), cve(2, OLD, exploited=True), cve(3, NOW - timedelta(days=10))])
    report = retention.run(conn, manifest, now=NOW)
    assert report.status == "done" and report.reason == "weekly" and report.deleted == 1 and report.window_days == 90
    assert ids(conn) == {"cve:CVE-2026-00002", "cve:CVE-2026-00003"}, "exploited and recent items stay"
    assert retired(conn) == {"cve:CVE-2026-00001"}
    assert month_doc(manifest.parent, "2026-05")["cve:CVE-2026-00001"]["summary"] == "CVE-2026-00001 summary", \
        "the archived copy is untouched"


def test_recent_visible_change_keeps_an_old_item(conn, published):
    manifest = published([cve(1, OLD)])
    db.upsert_items(conn, [cve(1, OLD, exploited=False, vendors=["Ivanti"])], now=NOW - timedelta(days=5))
    export(conn, manifest.parent, now=NOW - timedelta(days=4))
    assert retention.run(conn, manifest, now=NOW).deleted == 0
    assert ids(conn) == {"cve:CVE-2026-00001"}


def test_gate_only_items_the_published_manifest_holds(conn, published, tmp_path):
    manifest = published([cve(1, OLD)])
    db.upsert_items(conn, [cve(2, OLD)], now=OLD)                  # stored, never published
    db.upsert_items(conn, [cve(1, OLD, epss=0.3)], now=OLD + timedelta(days=5))   # written after the cursor
    report = retention.run(conn, manifest, now=NOW)
    assert report.deleted == 0 and ids(conn) == {"cve:CVE-2026-00001", "cve:CVE-2026-00002"}


def test_gate_month_must_match(conn, published):
    manifest = published([cve(1, OLD)])
    doc = json.loads(manifest.read_bytes())
    doc["item_month"]["cve:CVE-2026-00001"] = "2026-01"           # archived elsewhere: not proven
    manifest.write_text(json.dumps(doc))
    assert retention.run(conn, manifest, now=NOW).deleted == 0


@pytest.mark.parametrize("content", [
    None, b"", b"not json", b"[]", b'{"format": 99, "cursor": "2026-01-01T00:00:00Z", "item_month": {}}',
    b'{"format": 1, "cursor": "2026-01-01T00:00:00", "item_month": {}}',     # no time zone
    b'{"format": 1, "cursor": "yesterday", "item_month": {}}',
    b'{"format": 1, "item_month": {}}',
    b'{"format": 1, "cursor": "2026-01-01T00:00:00Z", "item_month": []}',
])
def test_missing_or_hostile_manifest_removes_nothing(conn, published, tmp_path, content):
    published([cve(1, OLD)])
    path = tmp_path / "other.json"
    if content is not None:
        path.write_bytes(content)
    report = retention.run(conn, path, now=NOW)
    assert report.status == "no-manifest" and ids(conn) == {"cve:CVE-2026-00001"}


def test_weekly_schedule(conn, published):
    manifest = published([cve(1, OLD)])
    assert retention.run(conn, manifest, now=NOW).status == "done"
    assert retention.run(conn, manifest, now=NOW + timedelta(days=6)).status == "not-due"
    assert retention.run(conn, manifest, now=NOW + timedelta(days=6), force=True).reason == "manual"
    assert retention.run(conn, manifest, now=NOW + timedelta(days=14)).reason == "weekly"


def test_dry_run_changes_nothing(conn, published):
    manifest = published([cve(1, OLD), cve(2, OLD)])
    report = retention.run(conn, manifest, now=NOW, dry_run=True)
    assert report.status == "dry-run" and report.would_delete == 2
    assert len(ids(conn)) == 2 and not retired(conn)
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) AS n FROM retention_log")
        assert cur.fetchone()["n"] == 0


def test_size_pressure_halves_the_window(conn, published, monkeypatch):
    # items published 120, 60 and 30 days ago, all unchanged for 30+ days
    manifest = published([cve(1, NOW - timedelta(days=120)), cve(2, NOW - timedelta(days=60)),
                          cve(3, NOW - timedelta(days=30))], at=NOW - timedelta(days=31))
    monkeypatch.setattr(retention, "QUOTA_BYTES", 1000)
    monkeypatch.setattr(retention, "db_bytes", lambda conn: 900)
    monkeypatch.setattr(retention, "used_bytes", lambda conn: 300 * len(ids(conn)) + 100)
    report = retention.run(conn, manifest, now=NOW)
    # 90 days: 1 removed (used 700 > 60 %); 45: 2 removed (400): done; 30-day-old item stays
    assert report.reason == "size" and report.status == "done"
    assert [p["window_days"] for p in report.passes] == [90, 45] and report.deleted == 2
    assert ids(conn) == {"cve:CVE-2026-00003"}


def test_size_pressure_stops_at_the_floor_and_says_so(conn, published, monkeypatch):
    manifest = published([cve(1, NOW - timedelta(days=10))], at=NOW - timedelta(days=9))
    monkeypatch.setattr(retention, "QUOTA_BYTES", 1000)
    monkeypatch.setattr(retention, "db_bytes", lambda conn: 950)
    monkeypatch.setattr(retention, "used_bytes", lambda conn: 950)
    report = retention.run(conn, manifest, now=NOW)
    assert report.status == "over-target" and [p["window_days"] for p in report.passes] == [90, 45, 22]
    assert ids(conn) == {"cve:CVE-2026-00001"}, "never below the 22-day floor"


def test_big_file_with_reusable_space_is_not_pressure(conn, published, monkeypatch):
    manifest = published([cve(1, OLD)])
    retention.run(conn, manifest, now=NOW)
    monkeypatch.setattr(retention, "QUOTA_BYTES", 1000)
    monkeypatch.setattr(retention, "db_bytes", lambda conn: 900)       # file still big after VACUUM
    monkeypatch.setattr(retention, "used_bytes", lambda conn: 300)     # but mostly reusable
    assert retention.run(conn, manifest, now=NOW + timedelta(hours=1)).status == "not-due"


def test_used_estimate_drops_after_removal(conn, published):
    manifest = published([cve(n, OLD, summary="x" * 1500) for n in range(1, 401)])
    before = retention.used_bytes(conn)
    retention.run(conn, manifest, now=NOW)
    after = retention.used_bytes(conn)
    assert after < before and after <= retention.db_bytes(conn)


def test_collectors_ignore_retired_ids(conn, published):
    manifest = published([cve(1, OLD)])
    retention.run(conn, manifest, now=NOW)
    result = db.upsert_items(conn, [cve(1, OLD, source="nvd", summary="")], now=NOW)
    assert (result.added, result.retired, result.revived) == (0, 1, 0)
    assert ids(conn) == set()
    assert db.upsert_items(conn, [cve(1, OLD, source="epss", epss=0.9)], now=NOW, insert_new=False).not_found == 1


def test_exploited_brings_it_back_and_export_merges_the_archive(conn, published):
    manifest = published([cve(1, OLD, vendors=["Ivanti"])])
    site = manifest.parent
    retention.run(conn, manifest, now=NOW)
    result = db.upsert_items(conn, [cve(1, OLD, source="cisa_kev", exploited=True, summary="")], now=NOW)
    assert (result.added, result.revived) == (0, 1)
    assert "cve:CVE-2026-00001" in ids(conn)

    export(conn, site, now=NOW)
    item = month_doc(site, "2026-05")["cve:CVE-2026-00001"]
    assert item["exploited"] is True
    assert item["summary"] == "CVE-2026-00001 summary", "archived text kept when the fresh copy has none"
    assert item["all_vendors"] == ["Ivanti"]
    assert {lk["source"] for lk in item["links"]} == {"cisa_kev", "cve_program"}
    assert item["first_seen"].startswith("2026-05"), "first seen is the original one"
    card = next(c for c in json.loads((site / "index.json").read_bytes())["items"] if c["id"] == "cve:CVE-2026-00001")
    assert card["exploited"] is True and card["vendors"] == ["Ivanti"]
    assert card["note"] == db.REVIVED_NOTE, "an old CVE newly exploited shows in the feed"

    # later exports keep merging (the database copy stays thin) and never lose the archive
    db.upsert_items(conn, [cve(1, OLD, source="cisa_kev", exploited=True, summary="", epss=0.5)], now=NOW + timedelta(hours=1))
    export(conn, site, now=NOW + timedelta(hours=1))
    item = month_doc(site, "2026-05")["cve:CVE-2026-00001"]
    assert item["summary"] == "CVE-2026-00001 summary" and item["epss"] == 0.5
    assert retention.run(conn, manifest, now=NOW + timedelta(days=30)).deleted == 0, "exploited: kept"


def test_full_export_keeps_the_archive(conn, published):
    manifest = published([cve(1, OLD), cve(2, OLD), cve(3, NOW - timedelta(days=5))])
    site = manifest.parent
    retention.run(conn, manifest, now=NOW)
    db.upsert_items(conn, [cve(2, OLD, source="cisa_kev", exploited=True, summary="")], now=NOW)   # revived
    result = export(conn, site, full=True, now=NOW)
    assert result["mode"] == "full" and "archive_missing" not in result
    may = month_doc(site, "2026-05")
    assert set(may) == {"cve:CVE-2026-00001", "cve:CVE-2026-00002"}
    assert may["cve:CVE-2026-00002"]["summary"] == "CVE-2026-00002 summary" and may["cve:CVE-2026-00002"]["exploited"]
    m = json.loads(manifest.read_bytes())
    assert m["item_month"]["cve:CVE-2026-00001"] == "2026-05" and m["months"]["2026-05"]["count"] == 2


def test_full_export_without_previous_files_reports_the_missing_archive(conn, published, tmp_path):
    manifest = published([cve(1, OLD)])
    retention.run(conn, manifest, now=NOW)
    result = export(conn, tmp_path / "elsewhere", full=True, now=NOW)
    assert result["archive_missing"] == 1


def test_as_of_counts_as_if_later_and_changes_nothing(conn, published, monkeypatch, capsys):
    """Items imported recently cannot go yet; --as-of shows what a later run would remove."""
    manifest = published([cve(1, OLD)], at=NOW - timedelta(days=5))     # imported 5 days ago
    assert retention.run(conn, manifest, now=NOW, force=True, dry_run=True).would_delete == 0
    later = (NOW + timedelta(days=40)).isoformat()
    monkeypatch.setattr(db, "connect", lambda dsn: contextlib.nullcontext(conn))   # keep the test connection open
    assert retention.main(["--dsn", "x", "--manifest", str(manifest), "--force", "--dry-run", "--as-of", later]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "dry-run" and out["would_delete"] == 1
    assert ids(conn) == {"cve:CVE-2026-00001"} and not retired(conn)


@pytest.mark.parametrize("args", [
    ["--as-of", "2026-12-20T00:00:00Z"],                       # without --dry-run
    ["--dry-run", "--as-of", "2026-12-20T00:00:00"],           # no time zone
    ["--dry-run", "--as-of", "next month"],
])
def test_as_of_rejects_bad_use(args):
    with pytest.raises(SystemExit) as e:
        retention.main(["--dsn", "x", *args])
    assert e.value.code == 2
