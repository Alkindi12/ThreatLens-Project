from datetime import date, datetime, timedelta, timezone

import pytest

from threatlens import db
from threatlens.model import Item, ItemType, SeverityLabel, SeverityOrigin, SourceRef, item_id

T0 = datetime(2026, 11, 15, 9, 20, tzinfo=timezone.utc)


def cve_item(**over) -> Item:
    base = dict(
        id=item_id(cve="CVE-2026-00001"), type=ItemType.VULNERABILITY,
        title="Remote code execution in a Windows print service",
        identifiers=["CVE-2026-00001"], published_at=T0,
        sources=[SourceRef(source="cve_program", url="https://cve.org/CVERecord?id=CVE-2026-00001", fetched_at=T0)],
    )
    base.update(over)
    return Item(**base)


def fetch(conn, item_id_):
    return conn.execute("SELECT * FROM items WHERE id=%s", (item_id_,)).fetchone()


def test_insert_then_identical_fetch_is_unchanged(conn):
    r = db.upsert_items(conn, [cve_item()], now=T0)
    assert (r.added, r.updated, r.unchanged) == (1, 0, 0)
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["first_seen_at"] == row["last_changed_at"] == T0
    assert row["change_note"] is None

    later = T0 + timedelta(hours=1)
    r = db.upsert_items(conn, [cve_item(sources=[SourceRef(source="cve_program", url="https://cve.org/CVERecord?id=CVE-2026-00001", fetched_at=later)])], now=later)
    assert (r.added, r.updated, r.unchanged) == (0, 0, 1)
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["last_changed_at"] == T0, "a refetch with no real change must not move last_changed_at"
    assert row["sources"][0]["fetched_at"].startswith("2026-11-15T10:20"), "but the fetch time refreshes silently"


def test_kev_marks_exploited_and_merges_into_same_item(conn):
    db.upsert_items(conn, [cve_item()], now=T0)
    t1 = T0 + timedelta(hours=2)
    kev = cve_item(
        type=ItemType.EXPLOITED_VULNERABILITY, exploited=True, exploited_since=date(2026, 11, 15),
        sources=[SourceRef(source="cisa_kev", url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog", fetched_at=t1)],
        extra={"kev_due_date": "2026-12-06"},
    )
    r = db.upsert_items(conn, [kev], now=t1)
    assert (r.added, r.updated) == (0, 1)
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["type"] == "exploited_vulnerability"
    assert row["exploited"] is True
    assert row["last_changed_at"] == t1
    assert "exploited: no → yes" in row["change_note"]
    assert "source added: cisa_kev" in row["change_note"]
    assert {s["source"] for s in row["sources"]} == {"cve_program", "cisa_kev"}
    assert row["extra"]["kev_due_date"] == "2026-12-06"
    assert conn.execute("SELECT count(*) AS n FROM items").fetchone()["n"] == 1


def test_vendor_severity_outranks_nvd_and_none_never_erases(conn):
    vendor = cve_item(severity_score=9.8, severity_label=SeverityLabel.CRITICAL, severity_origin=SeverityOrigin.VENDOR)
    db.upsert_items(conn, [vendor], now=T0)
    nvd = cve_item(severity_score=7.5, severity_label=SeverityLabel.HIGH, severity_origin=SeverityOrigin.NVD)
    r = db.upsert_items(conn, [nvd], now=T0 + timedelta(hours=1))
    assert r.updated == 0
    assert float(fetch(conn, vendor.id)["severity_score"]) == 9.8

    # the other way round: NVD first, then the vendor score arrives
    conn.execute("TRUNCATE explanations, items"); conn.commit()
    db.upsert_items(conn, [nvd], now=T0)
    r = db.upsert_items(conn, [vendor], now=T0 + timedelta(hours=1))
    assert r.updated == 1 and "severity 7.5 → 9.8 (vendor)" in r.notes[0]

    # a source with no score must not wipe it
    r = db.upsert_items(conn, [cve_item()], now=T0 + timedelta(hours=2))
    assert r.updated == 0 and float(fetch(conn, vendor.id)["severity_score"]) == 9.8


def test_epss_tiny_moves_are_not_stored_small_moves_are_silent_big_moves_are_noted(conn):
    db.upsert_items(conn, [cve_item(exploit_probability=0.1040)], now=T0)
    r = db.upsert_items(conn, [cve_item(exploit_probability=0.1044)], now=T0 + timedelta(days=1))
    assert r.updated == 0 and float(fetch(conn, "cve:CVE-2026-00001")["exploit_probability"]) == 0.104, "invisible: kept"
    r = db.upsert_items(conn, [cve_item(exploit_probability=0.1240)], now=T0 + timedelta(days=2))
    assert r.updated == 0 and float(fetch(conn, "cve:CVE-2026-00001")["exploit_probability"]) == 0.124, "10 % -> 12 %: silent"
    r = db.upsert_items(conn, [cve_item(exploit_probability=0.64)], now=T0 + timedelta(days=3))
    assert r.updated == 1 and "EPSS 12 % → 64 %" in r.notes[0]


@pytest.mark.parametrize("old, new, news", [(5, 7, False), (12, 21, False), (12, 22, True), (9, 10, True),
                                            (11, 9, True), (49, 50, True), (60, 45, True), (60, 52, False), (0, 9, False)])
def test_epss_move_is_news(old, new, news):
    assert db.epss_move_is_news(old, new) is news


def test_lists_merge_without_duplicates(conn):
    db.upsert_items(conn, [cve_item(products=["Windows Server 2019"], vendors=["Microsoft"])], now=T0)
    r = db.upsert_items(conn, [cve_item(products=["Windows Server 2022", "Windows Server 2019"])], now=T0 + timedelta(hours=1))
    assert r.updated == 1
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["products"] == ["Windows Server 2019", "Windows Server 2022"]
    assert row["vendors"] == ["Microsoft"]


def test_source_state_and_due_check(conn):
    st = db.ensure_source(conn, "nvd", interval_minutes=120)
    assert st["watermark"] is None and db.is_due(st, now=T0)
    db.record_success(conn, "nvd", watermark=T0, at=T0)
    st = db.get_source_state(conn, "nvd")
    assert st["watermark"] == T0 and st["consecutive_failures"] == 0
    assert not db.is_due(st, now=T0 + timedelta(minutes=30))
    assert db.is_due(st, now=T0 + timedelta(minutes=120))
    db.record_failure(conn, "nvd", "HTTP 503", at=T0 + timedelta(hours=2))
    db.record_failure(conn, "nvd", "HTTP 503", at=T0 + timedelta(hours=4))
    st = db.get_source_state(conn, "nvd")
    assert st["consecutive_failures"] == 2 and st["last_error"] == "HTTP 503"
    assert st["last_success_at"] == T0, "a failure keeps the last success and the watermark"
    assert st["watermark"] == T0


def test_run_record(conn):
    run_id = db.start_run(conn)
    row = db.finish_run(conn, run_id, result="ok", sources_run=["cisa_kev"], added=3, updated=1, notes={"cisa_kev": {"items": 4}})
    assert row["result"] == "ok" and row["added"] == 3 and row["db_bytes"] > 0
    assert row["duration_s"] is not None and row["finished_at"] >= row["started_at"]


def test_migrations_are_idempotent(dsn):
    from threatlens.migrate import apply_migrations
    assert apply_migrations(dsn) == []


# -- text precedence (migration 002) ------------------------------------------

def from_source(source, title, summary="", **over):
    return cve_item(
        title=title, summary=summary,
        sources=[SourceRef(source=source, url=f"https://{source}.test/CVE-2026-00001", fetched_at=T0)], **over,
    )


def suppliers(conn):
    row = fetch(conn, "cve:CVE-2026-00001")
    return row["title_source"], row["summary_source"], row["title"], row["summary"]


def test_insert_records_who_supplied_the_text(conn):
    db.upsert_items(conn, [from_source("nvd", "NVD title")], now=T0)
    assert suppliers(conn) == ("nvd", None, "NVD title", "")


def test_higher_rank_overwrites_lower_rank_but_not_back(conn):
    db.upsert_items(conn, [from_source("nvd", "NVD title", "nvd summary")], now=T0)
    r = db.upsert_items(conn, [from_source("cisa_kev", "KEV name", "KEV description")], now=T0 + timedelta(hours=1))
    assert r.updated == 1
    assert suppliers(conn) == ("cisa_kev", "cisa_kev", "KEV name", "KEV description")
    # NVD comes round again with its own text: no change, no ping-pong
    r = db.upsert_items(conn, [from_source("nvd", "NVD title", "nvd summary")], now=T0 + timedelta(hours=2))
    assert (r.updated, r.unchanged) == (0, 1)
    assert suppliers(conn) == ("cisa_kev", "cisa_kev", "KEV name", "KEV description")
    assert fetch(conn, "cve:CVE-2026-00001")["last_changed_at"] == T0 + timedelta(hours=1)


def test_equal_ranks_never_overwrite_each_other(conn):
    db.upsert_items(conn, [from_source("msrc", "Microsoft title")], now=T0)
    r = db.upsert_items(conn, [from_source("redhat", "Red Hat title")], now=T0 + timedelta(hours=1))
    assert r.notes == ["cve:CVE-2026-00001: source added: redhat"], "the new source is a change, the title is not"
    assert suppliers(conn) == ("msrc", None, "Microsoft title", "")
    r = db.upsert_items(conn, [from_source("redhat", "Red Hat title")], now=T0 + timedelta(hours=2))
    assert r.unchanged == 1


def test_a_source_may_change_its_own_text(conn):
    db.upsert_items(conn, [from_source("cisa_kev", "KEV name")], now=T0)
    r = db.upsert_items(conn, [from_source("cisa_kev", "KEV name (revised)")], now=T0 + timedelta(hours=1))
    assert r.updated == 1 and "title changed" in r.notes[0]
    assert suppliers(conn)[2] == "KEV name (revised)"


def test_empty_text_is_free_for_any_source(conn):
    db.upsert_items(conn, [from_source("cisa_kev", "KEV name", "")], now=T0)
    r = db.upsert_items(conn, [from_source("nvd", "NVD title", "NVD description")], now=T0 + timedelta(hours=1))
    assert r.updated == 1 and "summary added" in r.notes[0] and "title changed" not in r.notes[0]
    assert suppliers(conn) == ("cisa_kev", "nvd", "KEV name", "NVD description")


def test_published_at_keeps_the_earliest_silently(conn):
    db.upsert_items(conn, [from_source("cisa_kev", "KEV name", published_at=T0)], now=T0)
    earlier = T0 - timedelta(days=30)
    r = db.upsert_items(conn, [from_source("nvd", "x", published_at=earlier)], now=T0 + timedelta(hours=1))
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["published_at"] == earlier, "the real publication date wins"
    assert row["title"] == "KEV name"
    assert r.notes == ["cve:CVE-2026-00001: source added: nvd"], "only the new source is noted, not the date"
    # the same source corrects the date again: silent, no 'Updated' badge
    earliest = earlier - timedelta(days=1)
    r = db.upsert_items(conn, [from_source("nvd", "x", published_at=earliest)], now=T0 + timedelta(hours=2))
    row = fetch(conn, "cve:CVE-2026-00001")
    assert r.updated == 0 and row["published_at"] == earliest and row["last_changed_at"] == T0 + timedelta(hours=1)
    db.upsert_items(conn, [from_source("nvd", "x", published_at=T0 + timedelta(days=1))], now=T0 + timedelta(hours=3))
    assert fetch(conn, "cve:CVE-2026-00001")["published_at"] == earliest, "a later date never replaces an earlier one"


def test_record_success_http_cache(conn):
    db.ensure_source(conn, "s")
    db.record_success(conn, "s", T0, http_cache={"etag": '"e1"', "last_modified": "Mon"})
    assert (db.get_source_state(conn, "s")["http_etag"], db.get_source_state(conn, "s")["http_last_modified"]) == ('"e1"', "Mon")
    db.record_success(conn, "s", T0)  # a 304 run: validators untouched
    assert db.get_source_state(conn, "s")["http_etag"] == '"e1"'
    db.record_success(conn, "s", T0, http_cache={"etag": None, "last_modified": None})  # server stopped sending them
    assert db.get_source_state(conn, "s")["http_etag"] is None


# -- bulk upsert (step 6) -------------------------------------------------------

def many(n, prefix="CVE-2026-1", **over):
    return [cve_item(id=item_id(cve=f"{prefix}{i:04d}"), identifiers=[f"{prefix}{i:04d}"], title=f"Flaw {i}", **over) for i in range(n)]


def test_bulk_insert_across_batches(conn):
    r = db.upsert_items(conn, many(1203), now=T0, batch_size=500)
    assert (r.added, r.updated, r.unchanged) == (1203, 0, 0)
    assert conn.execute("SELECT count(*) AS n FROM items").fetchone()["n"] == 1203
    r = db.upsert_items(conn, many(1203), now=T0 + timedelta(hours=1), batch_size=500)
    assert (r.added, r.updated, r.unchanged) == (0, 0, 1203)
    assert conn.execute("SELECT count(*) AS n FROM items WHERE last_changed_at > %s", (T0,)).fetchone()["n"] == 0


def test_duplicate_ids_in_one_batch_merge_in_order(conn):
    a = cve_item(title="First title")
    b = cve_item(title="First title", summary="a summary arrives")
    c = cve_item(title="First title", summary="a summary arrives", products=["Windows"])
    r = db.upsert_items(conn, [a, b, c], now=T0)
    assert (r.added, r.updated, r.unchanged) == (1, 0, 0), "counts are per id"
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["summary"] == "a summary arrives" and row["products"] == ["Windows"] and row["change_note"] is None
    # existing id twice in one batch: both changes land, one 'updated', notes joined
    d = cve_item(title="First title", summary="a summary arrives", products=["Windows"], categories=["rce"])
    e = cve_item(title="First title", summary="a summary arrives", products=["Windows"], categories=["rce"], exploited=True)
    r = db.upsert_items(conn, [d, e], now=T0 + timedelta(hours=1))
    assert (r.added, r.updated, r.unchanged) == (0, 1, 0)
    row = fetch(conn, "cve:CVE-2026-00001")
    assert row["exploited"] is True and "categories added: rce" in row["change_note"] and "exploited: no → yes" in row["change_note"]


def test_a_record_with_nul_characters_is_stored_and_does_not_sink_the_batch(conn):
    """Pentest TL-2026-04: before the fix, one NUL made the whole batch fail (0 of the good records stored)."""
    from datetime import datetime, timezone

    from threatlens.model import Item, ItemType, SourceRef, item_id
    t = datetime(2026, 11, 24, tzinfo=timezone.utc)
    def one(n, title):
        c = f"CVE-2026-{n:05d}"
        return Item(id=item_id(cve=c), type=ItemType.VULNERABILITY, title=title, identifiers=[c], published_at=t,
                    sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=t)], extra={"x": "a\x00b"})
    db.upsert_items(conn, [one(1, "good"), one(2, "bad\x00title"), one(3, "good")], now=t)
    conn.commit()
    with conn.cursor() as cur:
        cur.execute("SELECT id, title FROM items WHERE id LIKE 'cve:CVE-2026-0000%' ORDER BY id")
        rows = cur.fetchall()
    assert [r["title"] for r in rows] == ["good", "badtitle", "good"]


def test_an_id_only_title_is_replaced_by_any_source_with_text(conn):
    db.upsert_items(conn, [from_source("cve_program", "CVE-2026-00001")], now=T0)
    r = db.upsert_items(conn, [from_source("nvd", "Foo allows remote code execution")], now=T0 + timedelta(hours=1))
    assert "title changed" in r.notes[0]
    assert suppliers(conn)[0] == "nvd" and suppliers(conn)[2] == "Foo allows remote code execution"
    r = db.upsert_items(conn, [from_source("nvd", "Foo allows remote code execution")], now=T0 + timedelta(hours=2))
    assert r.unchanged == 1


def test_epss_move_on_an_exploited_flaw_is_not_news(conn):
    db.upsert_items(conn, [cve_item(exploit_probability=0.05, exploited=True)], now=T0)
    r = db.upsert_items(conn, [cve_item(exploit_probability=0.60, exploited=True)], now=T0 + timedelta(days=1))
    assert r.notes == [], "stored, but no note: the flaw is already known to be exploited"
    assert float(fetch(conn, "cve:CVE-2026-00001")["exploit_probability"]) == 0.60
