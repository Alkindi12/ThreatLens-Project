"""Feed export: formats, incremental merge, 90-day window, month moves, link safety, status."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from threatlens import db
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.publish import Card, FORMAT, export, write_status

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)


def cve(n: int, published: datetime, *, epss=None, url=None, exploited=False, title=None, since=None) -> Item:
    c = f"CVE-2026-{n:05d}"
    return Item(
        id=item_id(cve=c), type=ItemType.EXPLOITED_VULNERABILITY if exploited else ItemType.VULNERABILITY,
        title=title or f"{c} title", summary=f"{c} summary", identifiers=[c], published_at=published,
        exploit_probability=epss, exploited=exploited, exploited_since=since, vendors=["V1", "V2", "V3", "V4"],
        sources=[SourceRef(source="cve_program", url=url or f"https://www.cve.org/CVERecord?id={c}", fetched_at=published)],
    )


def load(path):
    return json.loads(path.read_bytes())


@pytest.fixture
def site(tmp_path):
    return tmp_path / "data"


def test_full_export_formats(conn, site):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=3), epss=0.12), cve(2, NOW - timedelta(days=40))], now=NOW)
    result = export(conn, site, now=NOW)
    assert result["mode"] == "full" and result["changed_items"] == 2 and result["months_written"] == ["2026-10", "2026-11"]

    index = load(site / "index.json")
    assert index["format"] == FORMAT and index["window_days"] == 90 and index["count"] == 2
    card = next(c for c in index["items"] if c["id"] == "cve:CVE-2026-00001")
    assert set(card) == set(Card.model_fields) - {"exploited_since", "fix", "lead", "lead_ai"}, "compact fields only; no nulls"
    assert card["vendors"] == ["V1", "V2", "V3"] and card["epss"] == 0.12 and card["month"] == "2026-11"
    assert "summary" not in card

    month = load(site / "months" / "2026-11.json")
    full = month["items"][0]
    assert full["summary"] == "CVE-2026-00001 summary" and full["all_vendors"] == ["V1", "V2", "V3", "V4"]
    assert full["links"][0]["url"].startswith("https://www.cve.org/")

    manifest = load(site / "manifest.json")
    assert manifest["item_month"] == {"cve:CVE-2026-00001": "2026-11", "cve:CVE-2026-00002": "2026-10"}
    assert manifest["months"]["2026-11"]["count"] == 1 and len(manifest["months"]["2026-11"]["sha256"]) == 64
    assert not list(site.rglob("*.tmp")), "atomic writes leave no temporary files"


def test_card_carries_exploited_since(conn, site):
    old = NOW - timedelta(days=400)
    db.upsert_items(conn, [cve(1, old)], now=NOW - timedelta(days=200))
    # an old CVE added to CISA KEV two days ago: the card says when, for "newly exploited" counts
    db.upsert_items(conn, [cve(1, old, exploited=True, since=(NOW - timedelta(days=2)).date())], now=NOW)
    db.upsert_items(conn, [cve(2, NOW - timedelta(days=1), exploited=True)], now=NOW)  # exploited, date unknown
    export(conn, site, now=NOW)
    cards = {c["id"]: c for c in load(site / "index.json")["items"]}
    assert cards["cve:CVE-2026-00001"]["exploited_since"] == "2026-11-15"
    assert "exploited_since" not in cards["cve:CVE-2026-00002"]
    assert load(site / "manifest.json")["cards_have_exploited_since"] is True


def test_older_index_gets_exploited_since_from_month_files_once(conn, site):
    old = NOW - timedelta(days=400)
    db.upsert_items(conn, [cve(1, old)], now=NOW - timedelta(days=200))
    db.upsert_items(conn, [cve(1, old, exploited=True, since=(NOW - timedelta(days=2)).date())], now=NOW)
    export(conn, site, now=NOW)
    # turn the files into what the previous version wrote: no exploited_since on cards, no flag
    index, manifest = load(site / "index.json"), load(site / "manifest.json")
    for c in index["items"]:
        c.pop("exploited_since", None)
    del manifest["cards_have_exploited_since"]
    (site / "index.json").write_text(json.dumps(index))
    (site / "manifest.json").write_text(json.dumps(manifest))

    result = export(conn, site, now=NOW + timedelta(hours=1))   # nothing changed in the database
    assert result["mode"] == "incremental" and result["changed_items"] == 0, "the upgrade is still written"
    card = load(site / "index.json")["items"][0]
    assert card["exploited_since"] == "2026-11-15"
    assert load(site / "manifest.json")["cards_have_exploited_since"] is True
    assert export(conn, site, now=NOW + timedelta(hours=2))["mode"] == "no-change", "only once"


def test_no_change_leaves_data_files_untouched(conn, site):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=3))], now=NOW)
    export(conn, site, now=NOW)
    before = {p: p.read_bytes() for p in site.rglob("*.json")}
    result = export(conn, site, now=NOW + timedelta(hours=1))
    assert result == {"mode": "no-change", "changed_items": 0, "months_written": [], "index_count": 1}
    assert {p: p.read_bytes() for p in site.rglob("*.json")} == before


def test_incremental_reads_and_rewrites_only_what_changed(conn, site):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=3)), cve(2, NOW - timedelta(days=40))], now=NOW)
    export(conn, site, now=NOW)
    october = (site / "months" / "2026-10.json").read_bytes()
    later = NOW + timedelta(hours=1)
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=3), epss=0.5)], now=later)  # EPSS only: a silent update
    result = export(conn, site, now=later)
    assert result["mode"] == "incremental" and result["changed_items"] == 1 and result["months_written"] == ["2026-11"]
    assert (site / "months" / "2026-10.json").read_bytes() == october
    card = next(c for c in load(site / "index.json")["items"] if c["id"] == "cve:CVE-2026-00001")
    assert card["epss"] == 0.5


def test_window_published_or_visibly_changed(conn, site):
    old = NOW - timedelta(days=400)
    db.upsert_items(conn, [cve(1, old), cve(2, old, epss=0.001), cve(3, NOW - timedelta(days=89))],
                    now=NOW - timedelta(days=200))
    # CVE 1: added to the exploited list today (a visible change); CVE 2: a silent EPSS move (0.1 % -> 0.2 %)
    db.upsert_items(conn, [cve(1, old, exploited=True), cve(2, old, epss=0.002)], now=NOW)
    export(conn, site, now=NOW)
    ids = {c["id"] for c in load(site / "index.json")["items"]}
    assert ids == {"cve:CVE-2026-00001", "cve:CVE-2026-00003"}
    assert (site / "months" / "2025-10.json").exists(), "old items still go to their month archive"


def test_first_epss_score_never_puts_an_old_cve_in_the_window(conn, site):
    old = NOW - timedelta(days=400)
    db.upsert_items(conn, [cve(1, old), cve(2, old), cve(3, old)], now=NOW - timedelta(days=200))
    db.upsert_items(conn, [cve(1, old, epss=0.3)], now=NOW)                   # first score: silent now
    with conn.cursor() as cur:   # rows marked before the fix: notes made only of the first EPSS score
        for n, note in ((2, "EPSS 0 %; source added: epss"), (3, "EPSS 1 %; source added: epss; summary changed")):
            cur.execute("UPDATE items SET change_note = %s, last_changed_at = %s WHERE id = %s",
                        (note, NOW, f"cve:CVE-2026-{n:05d}"))
    conn.commit()
    export(conn, site, now=NOW)
    ids = {c["id"] for c in load(site / "index.json")["items"]}
    assert ids == {"cve:CVE-2026-00003"}, "only a real change (summary changed) brings an old CVE back"


def test_a_first_epss_note_is_not_published_as_a_change(conn, site):
    """No 'Updated' badge for a new CVE whose only note is its first EPSS score (rows marked before the fix)."""
    db.upsert_items(conn, [cve(4, NOW - timedelta(days=1))], now=NOW - timedelta(days=1))
    with conn.cursor() as cur:
        cur.execute("UPDATE items SET change_note = %s WHERE id = 'cve:CVE-2026-00004'", ("EPSS 0 %; source added: epss",))
    conn.commit()
    export(conn, site, now=NOW)
    card = next(c for c in load(site / "index.json")["items"] if c["id"] == "cve:CVE-2026-00004")
    assert card["note"] is None, "still in the feed (published in the window), without the badge"


def test_carried_over_cards_lose_a_first_epss_note(conn, site):
    """Incremental export keeps unchanged cards from index.json: their old first-EPSS notes go too."""
    import json as _json
    db.upsert_items(conn, [cve(5, NOW - timedelta(days=1)), cve(6, NOW - timedelta(days=1))], now=NOW - timedelta(days=1))
    export(conn, site, now=NOW - timedelta(hours=2))
    index = load(site / "index.json")
    for c in index["items"]:
        c["note"] = "EPSS 1 %; source added: epss"          # as written before the fix
    (site / "index.json").write_text(_json.dumps(index))
    db.upsert_items(conn, [cve(6, NOW - timedelta(days=1), epss=0.5)], now=NOW)   # some change, so the index is rewritten
    export(conn, site, now=NOW)
    notes = {c["id"]: c["note"] for c in load(site / "index.json")["items"]}
    assert notes["cve:CVE-2026-00005"] is None


def test_exploited_items_stay_in_the_window_at_any_age(conn, site):
    old = NOW - timedelta(days=2000)
    db.upsert_items(conn, [cve(1, old, exploited=True), cve(2, old)], now=NOW - timedelta(days=500))
    export(conn, site, now=NOW)
    assert {c["id"] for c in load(site / "index.json")["items"]} == {"cve:CVE-2026-00001"}


def test_is_minor_note():
    assert db.is_minor_note("EPSS 0 %; source added: epss") and db.is_minor_note("EPSS 64 %")
    assert db.is_minor_note("EPSS 5 % → 7 %"), "a small move is not news (2026-11-26): old cards leave the feed"
    assert db.is_minor_note("EPSS 3 % → 4 %; source added: epss")
    assert not db.is_minor_note("EPSS 5 % → 11 %"), "crossing 10 % is news"
    assert not db.is_minor_note("EPSS 5 % → 7 %; summary changed")
    assert not db.is_minor_note("EPSS 1 %; exploited: no → yes")
    assert not db.is_minor_note(None) and not db.is_minor_note("")


def test_is_minor_note_enrichment_links():
    for note in (
        "source added: ghsa",
        "identifiers added: GHSA-abcd-efgh-ijkl; products added: lodash, express …; source added: ghsa",
        "products added: openssl; vendors added: canonical; source added: ubuntu",
        "EPSS 3 %; source added: cisco; platforms added: ios",
        "source added: cert_eu; identifiers added: CERT-EU-2026-001",
    ):
        assert db.is_minor_note(note), note
    for note in (
        "severity unrated → 7.5 (vendor); source added: ghsa",      # a severity fill stays visible
        "source added: ghsa; exploited: no → yes",
        "summary added; source added: ubuntu",
        "products added: openssl",                                  # no enrichment source: stays visible
    ):
        assert not db.is_minor_note(note), note


def test_nvd_bookkeeping_is_not_news():
    for note in (
        "source added: nvd",
        "source added: nvd; identifiers added: GHSA-abcd-efgh-ijkl",
        "cpe_vendors added; cpe_products added",
        "source added: nvd; nvd_cvss_vector added; nvd_cvss_version added; cwes changed",
        "cve_references changed",
        "cwes added; products added: Foo",
        "kev_references changed; EPSS 3 % → 4 %",
    ):
        assert db.is_minor_note(note), note
    for note in (
        "source added: nvd; severity unrated → 9.8 (nvd)",           # a first score is news
        "cwes changed; summary changed",
        "cpe_products added; exploited: no → yes",
        "kev_due_date added",                                       # a KEV deadline is news
        "source added: msrc",
    ):
        assert not db.is_minor_note(note), note


def test_window_drops_items_that_age_out(conn, site):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=89))], now=NOW)
    export(conn, site, now=NOW)
    db.upsert_items(conn, [cve(2, NOW)], now=NOW + timedelta(days=2))
    export(conn, site, now=NOW + timedelta(days=2))
    assert {c["id"] for c in load(site / "index.json")["items"]} == {"cve:CVE-2026-00002"}


def test_item_moving_to_an_earlier_month_leaves_its_old_month(conn, site):
    db.upsert_items(conn, [cve(1, datetime(2026, 11, 2, tzinfo=timezone.utc))], now=NOW)
    export(conn, site, now=NOW)
    later = NOW + timedelta(hours=1)
    db.upsert_items(conn, [cve(1, datetime(2026, 10, 30, tzinfo=timezone.utc))], now=later)  # earliest date wins
    export(conn, site, now=later)
    assert load(site / "months" / "2026-11.json")["count"] == 0
    assert [i["id"] for i in load(site / "months" / "2026-10.json")["items"]] == ["cve:CVE-2026-00001"]
    assert load(site / "manifest.json")["item_month"]["cve:CVE-2026-00001"] == "2026-10"


def test_non_web_links_are_never_published(conn, site):
    db.upsert_items(conn, [cve(1, NOW, url="javascript:alert(document.cookie)")], now=NOW)
    export(conn, site, now=NOW)
    item = load(site / "months" / "2026-11.json")["items"][0]
    assert item["links"] == [] and item["sources"] == []
    raw = (site / "months" / "2026-11.json").read_text()
    assert "javascript:" not in raw


def test_hostile_text_is_stored_as_plain_data(conn, site):
    db.upsert_items(conn, [cve(1, NOW, title='<img src=x onerror="alert(1)">')], now=NOW)
    export(conn, site, now=NOW)
    card = load(site / "index.json")["items"][0]
    assert card["title"] == 'V1: <img src=x onerror="alert(1)">', "kept as text; the page must escape it"


def test_output_models_refuse_unknown_fields():
    with pytest.raises(ValidationError):
        Card(id="x", type="news", title="t", ids=[], published="2026-11-17", changed="2026-11-17", note=None,
             sev="unrated", score=None, exploited=False, epss=None, vendors=[], products=[], platforms=[],
             categories=[], sources=[], month="2026-11", script="<b>")


def test_wrong_manifest_format_means_full_export(conn, site):
    db.upsert_items(conn, [cve(1, NOW)], now=NOW)
    export(conn, site, now=NOW)
    (site / "manifest.json").write_text('{"format": 999}')
    assert export(conn, site, now=NOW)["mode"] == "full"


def test_status_file(conn, site):
    db.upsert_items(conn, [cve(1, NOW)], now=NOW)
    db.ensure_source(conn, "nvd")
    db.record_failure(conn, "nvd", "HTTP 503 " + "x" * 1000, at=NOW)
    run_id = db.start_run(conn)
    db.finish_run(conn, run_id, result="partial", sources_run=["nvd"], added=1, updated=0)
    result = export(conn, site, now=NOW)
    write_status(conn, site, result, now=NOW)
    status = load(site / "status.json")
    assert status["db_bytes"] > 0 and status["run"]["result"] == "partial" and status["publish"]["mode"] == "full"
    nvd = next(s for s in status["sources"] if s["source"] == "nvd")
    assert nvd["failures"] == 1 and len(nvd["error"]) == 300


@pytest.mark.parametrize("env, expected", [
    ("someone/threatlens", "someone/threatlens"),
    ("", None), ("x/..", None), ("a b/c", None), (" x/y\n", "x/y"), ("x/y\nz", None), ("x/y/z", None),
])
def test_status_repo_comes_from_github_repository_and_is_checked(conn, site, monkeypatch, env, expected):
    monkeypatch.setenv("GITHUB_REPOSITORY", env)
    write_status(conn, site, {"mode": "no-change"}, now=NOW)
    assert load(site / "status.json")["repo"] == expected


# --- Stage 4: AI explanations in the month files ------------------------------------------

def _explained(n):
    return {"item_id": item_id(cve=f"CVE-2026-{n:05d}"), "model": "gemini-x", "hash": "h", "input_tokens": 1,
            "output_tokens": 1, "body": {"en": {"what_happened": "A flaw.", "how_it_works": "Bad input.",
                                                 "who_is_affected": "Owners.", "what_to_do": "Update."},
                                          "ar": None, "categories": ["Injection"], "label": "AI-generated summary"}}


def test_explanation_reaches_the_month_file_in_the_next_incremental_export(conn, site):
    from threatlens.explain.__main__ import store

    db.upsert_items(conn, [cve(1, NOW - timedelta(days=3)), cve(2, NOW - timedelta(days=3))], now=NOW)
    export(conn, site, now=NOW)
    first = {i["id"]: i for i in load(site / "months" / "2026-11.json")["items"]}
    assert all("explanation" not in i for i in first.values()), "no key at all when there is no explanation"

    store(conn, [_explained(1)])
    result = export(conn, site, now=NOW + timedelta(hours=1))
    assert result["mode"] == "incremental" and result["changed_items"] == 1, "only the explained item is re-read"
    items = {i["id"]: i for i in load(site / "months" / "2026-11.json")["items"]}
    e = items["cve:CVE-2026-00001"]["explanation"]
    assert e["what_to_do"] == "Update." and e["model"] == "gemini-x" and e["label"] == "AI-generated summary"
    assert "categories" not in e and "ar" not in e, "the assistant's tags and off-switched Arabic stay private"
    assert e["created"].endswith("Z")
    assert "explanation" not in items["cve:CVE-2026-00002"]
    card = next(c for c in load(site / "index.json")["items"] if c["id"] == "cve:CVE-2026-00001")
    assert card["note"] is None, "a new explanation is not news: no Updated badge"


def test_malformed_explanation_is_left_out(conn, site):
    from threatlens.explain.__main__ import store

    db.upsert_items(conn, [cve(1, NOW - timedelta(days=3))], now=NOW)
    bad = _explained(1)
    bad["body"]["en"]["what_to_do"] = "x" * 2000
    store(conn, [bad])
    export(conn, site, now=NOW)
    assert "explanation" not in load(site / "months" / "2026-11.json")["items"][0]


def test_old_card_in_the_feed_only_for_a_small_epss_move_leaves_it(conn, site):
    """2026-11-26: ~11,000 old CVEs were in the feed only for "EPSS 3 % → 4 %". Their cards are
    carried in index.json; the next export drops them without re-reading the rows."""
    old = NOW - timedelta(days=400)
    db.upsert_items(conn, [cve(1, old), cve(2, old), cve(3, NOW - timedelta(days=2))], now=old)
    export(conn, site, now=NOW - timedelta(days=1))
    index = load(site / "index.json")
    note_of = {"cve:CVE-2026-00001": "EPSS 3 % → 4 %", "cve:CVE-2026-00002": "EPSS 5 % → 11 %"}
    # put the two old cards in as an earlier export would have (changed yesterday, with those notes)
    base = next(c for c in index["items"] if c["id"] == "cve:CVE-2026-00003")
    for id_, note in note_of.items():
        index["items"].append({**base, "id": id_, "note": note, "published": old.isoformat().replace("+00:00", "Z"),
                               "changed": (NOW - timedelta(days=1)).isoformat().replace("+00:00", "Z")})
    (site / "index.json").write_text(json.dumps(index))
    db.upsert_items(conn, [cve(3, NOW - timedelta(days=2), epss=0.5)], now=NOW)     # something changed: not a no-change run
    export(conn, site, now=NOW)
    ids = {c["id"] for c in load(site / "index.json")["items"]}
    assert "cve:CVE-2026-00001" not in ids, "a 1-point EPSS move is not news"
    assert "cve:CVE-2026-00002" in ids, "crossing 10 % still is"


def test_published_text_is_cleaned_and_old_files_are_cleaned_once(conn, site):
    kernel = Item(**{**cve(1, NOW - timedelta(days=1)).model_dump(),
                     "title": "ntfs: validate sizes", "summary": "In the Linux kernel, the following vulnerability "
                     "has been resolved: ntfs: validate sizes The size was not checked."})
    db.upsert_items(conn, [kernel], now=NOW)
    export(conn, site, now=NOW)
    month = load(site / "months" / "2026-11.json")["items"][0]
    assert month["title"] == "Linux kernel: ntfs: validate sizes"
    assert month["summary"] == "The size was not checked."
    # files written by the previous version: raw text, no flag -> cleaned once from the files only
    for name in ("months/2026-11.json", "index.json"):
        doc = load(site / name)
        doc["items"][0]["title"] = "CVE-2026-00001"
        (site / name).write_text(json.dumps(doc))
    manifest = load(site / "manifest.json")
    del manifest["text_cleaned_v2"]
    (site / "manifest.json").write_text(json.dumps(manifest))
    result = export(conn, site, now=NOW + timedelta(hours=1))
    assert result["changed_items"] == 0, "no database row is read for the clean-up"
    assert load(site / "index.json")["items"][0]["title"] == "V1: The size was not checked", "vendor in front"
    assert load(site / "manifest.json")["text_cleaned_v2"] is True
    assert export(conn, site, now=NOW + timedelta(hours=2))["mode"] == "no-change", "only once"


@pytest.mark.parametrize("item_type, extra, expected", [
    ("patch", {}, True),
    ("vulnerability", {"msrc_release": "2026-Nov"}, False),                 # whose product? unknown: no
    ("vulnerability", {"msrc_release": "2026-Nov", "cve_assigner": "microsoft"}, True),
    ("vulnerability", {"redhat_fix_available": True}, True),
    ("vulnerability", {"ubuntu_fix_available": True}, True),
    ("vulnerability", {"ghsa_packages": [{"name": "x", "fixed": ["1.2.3"]}]}, True),
    ("vulnerability", {"ghsa_packages": [{"name": "x", "fixed": []}]}, False),
    ("vulnerability", {"ghsa_packages": "junk", "redhat_fix_available": "yes"}, False),
    ("vulnerability", None, False),
])
def test_has_fix(item_type, extra, expected):
    from threatlens.publish import has_fix
    assert has_fix(item_type, extra) is expected


def test_microsofts_release_is_a_fix_only_for_microsofts_own_flaws():
    from threatlens.publish import has_fix
    assert has_fix("vulnerability", {"msrc_release": "2026-Nov"}, ["Microsoft"]) is True
    assert has_fix("vulnerability", {"msrc_release": "2026-Nov"}, ["Google"]) is False, "Chromium fixed in Edge"
    assert has_fix("vulnerability", {"msrc_release": "2026-Nov", "ubuntu_fix_available": True}, ["Linux"]) is True


def test_cards_say_when_a_fix_is_known(conn, site):
    fixed = Item(**{**cve(1, NOW).model_dump(), "extra": {"ubuntu_fix_available": True}})
    db.upsert_items(conn, [fixed, cve(2, NOW)], now=NOW)
    export(conn, site, now=NOW)
    cards = {c["id"]: c for c in load(site / "index.json")["items"]}
    assert cards["cve:CVE-2026-00001"]["fix"] is True
    assert "fix" not in cards["cve:CVE-2026-00002"], "left out when unknown"


def test_visible_note():
    assert db.visible_note("EPSS 23 % → 7 %", exploited=True) is None, "exploited: the chance says nothing new"
    assert db.visible_note("EPSS 23 % → 7 %", exploited=False) == "EPSS 23 % → 7 %"
    assert db.visible_note("EPSS 5 % → 40 %; summary changed", exploited=True) == "summary changed"
    assert db.visible_note("source added: nvd; cwes added", exploited=False) is None
    assert db.visible_note(None, exploited=True) is None and db.visible_note("", exploited=False) is None


def test_carried_exploited_card_loses_an_epss_note(conn, site):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=200), exploited=True, since=(NOW - timedelta(days=100)).date())],
                    now=NOW - timedelta(days=100))
    export(conn, site, now=NOW - timedelta(days=1))
    index = load(site / "index.json")
    index["items"][0]["note"] = "EPSS 23 % → 7 %"      # written by the previous version
    (site / "index.json").write_text(json.dumps(index))
    db.upsert_items(conn, [cve(2, NOW)], now=NOW)        # any change, so the index is written again
    export(conn, site, now=NOW)
    card = next(c for c in load(site / "index.json")["items"] if c["id"] == "cve:CVE-2026-00001")
    assert card["note"] is None


def test_lead_line():
    from threatlens.publish import lead_of
    assert lead_of("news", "CISA and partners warn of SafePay. The group targets hospitals.", None) == (
        "CISA and partners warn of SafePay.", False)
    assert lead_of("vulnerability", "A long description.", None) == (None, False), "flaws: AI headline only"
    assert lead_of("breach", "In 2026, Foo suffered a breach at a provider . The data was sold.", None) == (
        "In 2026, Foo suffered a breach at a provider.", False)
    ai = {"headline": "Foo flaw lets attackers read files"}
    assert lead_of("vulnerability", "x", ai) == ("Foo flaw lets attackers read files", True)
    assert lead_of("news", "First. Second.", {"headline": "x"}) == ("First.", False), "a bad headline is not used"
    text, ai_made = lead_of("breach", "word " * 60, None)
    assert len(text) <= 162 and text.endswith(" …") and not ai_made


def test_news_card_carries_its_lead(conn, site):
    story = Item(id=item_id(url="https://example.org/s"), type=ItemType.NEWS, title="Warning",
                 summary="Agencies warn of a ransomware group. More text follows.", published_at=NOW,
                 sources=[SourceRef(source="ncsc", url="https://example.org/s", fetched_at=NOW)])
    db.upsert_items(conn, [story, cve(1, NOW)], now=NOW)
    export(conn, site, now=NOW)
    cards = {c["id"]: c for c in load(site / "index.json")["items"]}
    assert cards[story.id]["lead"] == "Agencies warn of a ransomware group." and "lead_ai" not in cards[story.id]
    assert "lead" not in cards["cve:CVE-2026-00001"]


def test_one_time_file_pass_corrects_fix_lead_and_notes(conn, site):
    """Files written before 1.1: a wrong "fix" (Microsoft's release for a Chromium flaw), a missing news
    lead and an EPSS note on an exploited flaw are corrected from the files alone, once."""
    chromium = Item(**{**cve(1, NOW).model_dump(), "vendors": ["Google"], "extra": {"msrc_release": "2026-Nov"}})
    kev = cve(2, NOW, exploited=True, since=NOW.date())
    story = Item(id=item_id(url="https://example.org/s"), type=ItemType.NEWS, title="Warning",
                 summary="Agencies warn of a group. More text.", published_at=NOW,
                 sources=[SourceRef(source="ncsc", url="https://example.org/s", fetched_at=NOW)])
    db.upsert_items(conn, [chromium, kev, story], now=NOW)
    export(conn, site, now=NOW)
    month_path = site / "months" / "2026-11.json"
    # make the files look like the previous version wrote them
    for path in (month_path, site / "index.json"):
        doc = load(path)
        for it in doc["items"]:
            if it["id"] == "cve:CVE-2026-00001":
                it["fix"] = True
            if it["id"] == story.id:
                it.pop("lead", None)
            if it["id"] == "cve:CVE-2026-00002":
                it["note"] = "EPSS 3 % → 60 %"
        path.write_text(json.dumps(doc))
    manifest = load(site / "manifest.json")
    del manifest["text_cleaned_v2"]
    (site / "manifest.json").write_text(json.dumps(manifest))

    export(conn, site, now=NOW + timedelta(hours=1))
    for path in (month_path, site / "index.json"):
        items = {i["id"]: i for i in load(path)["items"]}
        assert "fix" not in items["cve:CVE-2026-00001"], path.name
        assert items[story.id]["lead"] == "Agencies warn of a group.", path.name
        assert items["cve:CVE-2026-00002"]["note"] is None, path.name
    month_meta = load(site / "manifest.json")["months"]["2026-11"]
    assert month_meta["sha256"] == __import__("hashlib").sha256(month_path.read_bytes()).hexdigest(), "checksum kept true"
