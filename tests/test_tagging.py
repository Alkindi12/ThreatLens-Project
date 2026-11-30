"""Rule-based tagging: rule files, matching, vendor names, silent tags, re-tag."""
import json
import time
from datetime import datetime, timezone

import pytest

from threatlens import db
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.tagging import RuleError, load_rules, normalise_vendors, tags_for
from threatlens.tagging.__main__ import retag

T0 = datetime(2026, 11, 17, tzinfo=timezone.utc)


def tags(title="", summary="", vendors=(), products=(), extra=None, type_="vulnerability"):
    return tags_for(type_=type_, title=title, summary=summary, vendors=list(vendors), products=list(products),
                    extra=extra or {})


# -- rule files ------------------------------------------------------------------

def test_shipped_rule_files_load():
    r = load_rules()
    assert [p.tag for p in r.platforms] == ["Windows", "Linux", "macOS", "Android", "iOS", "Network devices",
                                            "Cloud", "Web applications"]
    assert "Patch release" in [c.tag for c in r.categories] and len(r.categories) == 15


def write_rules(tmp_path, platforms=None, categories=None, vendors=None):
    (tmp_path / "platforms.json").write_text(json.dumps(platforms or {"Windows": {"terms": ["windows"]}}))
    (tmp_path / "categories.json").write_text(json.dumps(categories or {"Patch release": {"types": ["patch"]}}))
    (tmp_path / "vendors.json").write_text(json.dumps(vendors or {"canonical": ["Ivanti"]}))
    return tmp_path


@pytest.mark.parametrize("platforms, message", [
    ({"Windows": {"regex": ["win.*"]}}, "unknown keys"),
    ({"Windows": {"terms": ["win\\d+.*"]}}, "not a plain word"),
    ({"Windows": {"terms": ["x" * 81]}}, "not a plain word"),
    ({"Windows": {"cwes": ["79"]}}, "not a CWE id"),
])
def test_bad_rule_files_are_refused(tmp_path, platforms, message):
    with pytest.raises(RuleError, match=message):
        load_rules(write_rules(tmp_path, platforms=platforms))


def test_rule_words_are_literal_never_patterns(tmp_path):
    r = load_rules(write_rules(tmp_path, platforms={"Windows": {"terms": ["(a+)+"]}}))
    start = time.monotonic()
    assert tags_for(type_="news", title="a" * 50_000 + "!", summary="", vendors=[], products=[], extra={}, r=r)[0] == []
    assert time.monotonic() - start < 1, "no catastrophic backtracking"
    assert tags_for(type_="news", title="see (a+)+ here", summary="", vendors=[], products=[], extra={}, r=r)[0] == ["Windows"]


# -- matching ------------------------------------------------------------------

def test_whole_words_only():
    assert tags(title="Windows Kernel Elevation of Privilege Vulnerability") == (["Windows"], ["Privilege escalation"])
    assert tags(title="Windowsill controller bug")[0] == []
    assert tags(title="PHPMailer flaw")[0] == [], "php must not match inside phpmailer"


def test_ios_depends_on_the_vendor():
    assert tags(title="Fixed in iOS 26.7", vendors=["Apple"])[0] == ["iOS"]
    assert tags(title="Cisco IOS XE web UI flaw", vendors=["Cisco"])[0] == ["Network devices"]


def test_cwe_is_the_main_category_signal():
    assert tags(title="Some flaw", extra={"cwes": ["CWE-79"]}) == (["Web applications"], ["Cross-site scripting"])
    assert tags(title="Some flaw", extra={"cwes": ["CWE-416: Use After Free"]})[1] == ["Memory corruption"]


def test_flags_and_types():
    assert "Ransomware" in tags(title="x", extra={"kev_ransomware": True})[1]
    assert "Ransomware" not in tags(title="x", extra={"kev_ransomware": False})[1]
    assert tags(title="Red Hat: kernel update", type_="patch")[1] == ["Patch release"]


def test_breach_words_count_only_in_news():
    assert "Data breach" in tags(title="Retailer confirms breach of customer data", type_="news")[1]
    assert "Data breach" not in tags(title="Sandbox breach in a browser", type_="vulnerability")[1]


def test_vendor_names():
    assert normalise_vendors(["ivanti", "Ivanti", "n/a", "AWS", "amazon", "Some Vendor"]) == \
        ["Ivanti", "Amazon Web Services", "Some Vendor"]


# -- in the database -------------------------------------------------------------

def cve(title, vendors=(), cwes=None, kev_ransomware=None):
    extra = {}
    if cwes:
        extra["cwes"] = cwes
    if kev_ransomware is not None:
        extra["kev_ransomware"] = kev_ransomware
    return Item(id=item_id(cve="CVE-2026-0001"), type=ItemType.VULNERABILITY, title=title,
                identifiers=["CVE-2026-0001"], published_at=T0, vendors=list(vendors), extra=extra,
                sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=T0)])


def row(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT vendors, platforms, categories, change_note, last_changed_at FROM items")
        return cur.fetchone()


def test_every_write_is_tagged_and_tags_are_silent(conn):
    db.upsert_items(conn, [cve("Windows SMB flaw", ["microsoft corporation"])], now=T0)
    first = row(conn)
    assert first["vendors"] == ["Microsoft"] and first["platforms"] == ["Windows"] and first["categories"] == []
    later = datetime(2026, 11, 18, tzinfo=timezone.utc)
    result = db.upsert_items(conn, [cve("Windows SMB flaw", ["Microsoft"], cwes=["CWE-416"])], now=later)
    second = row(conn)
    assert second["categories"] == ["Memory corruption"]
    assert result.updated == 1 and second["change_note"] == "cwes added", "the CWE is the news, the tag is not"


def test_vendor_variants_never_show_as_a_change(conn):
    db.upsert_items(conn, [cve("Flaw", ["Ivanti"])], now=T0)
    result = db.upsert_items(conn, [cve("Flaw", ["ivanti"])], now=datetime(2026, 11, 18, tzinfo=timezone.utc))
    assert result.updated == 0 and row(conn)["vendors"] == ["Ivanti"]


def test_retag_is_idempotent(conn):
    db.upsert_items(conn, [cve("Flaw", ["Ivanti"], kev_ransomware=True)], now=T0)
    with conn.cursor() as cur:  # as stored before tagging existed
        cur.execute("UPDATE items SET platforms='{}', categories='{}', vendors='{ivanti,IVANTI}'")
    conn.commit()
    first = retag(conn)
    assert (first["items"], first["changed"], first["vacuums"]) == (1, 1, 1)
    assert row(conn)["vendors"] == ["Ivanti"] and row(conn)["categories"] == ["Ransomware"]
    again = retag(conn)
    assert (again["items"], again["changed"], again["vacuums"]) == (1, 0, 0), "nothing changed: no vacuum"


def test_retag_vacuums_between_batches(conn, monkeypatch):
    from threatlens.tagging import __main__ as cli
    items = [cve(f"Flaw {n}", ["Ivanti"]) for n in range(2500)]
    for n, it in enumerate(items):
        items[n] = it.model_copy(update={"id": f"cve:CVE-2026-{n:05d}", "identifiers": [f"CVE-2026-{n:05d}"]})
    db.upsert_items(conn, items, now=T0)
    with conn.cursor() as cur:
        cur.execute("UPDATE items SET platforms='{}', categories='{}', vendors='{ivanti}'")
    conn.commit()
    calls = []
    real = cli._vacuum
    monkeypatch.setattr(cli, "_vacuum", lambda c: (calls.append(1), real(c)))
    out = retag(conn, vacuum_every=1000)
    assert out["changed"] == 2500
    assert len(calls) == out["vacuums"] == 3, "after rows 1000 and 2000, and once at the end"
    assert out["db_bytes_after"] > 0 and out["db_bytes_before"] > 0


def test_microsoft_windows_software_is_tagged_windows():
    """Office, SQL Server, SharePoint, Exchange, .NET Framework ... are Windows software even when the
    title never says "Windows" (2026-11-24 analysis: ~950 such CVEs in the feed window were untagged)."""
    ms = ["Microsoft"]
    assert "Windows" in tags(title="Microsoft Office Word Remote Code Execution Vulnerability", vendors=ms)[0]
    assert "Windows" in tags(title="Microsoft SQL Server Elevation of Privilege Vulnerability", vendors=ms)[0]
    assert "Windows" in tags(title="Remote Code Execution", products=["Microsoft .NET Framework 3.5"], vendors=ms)[0]
    assert "Windows" in tags(title="Office Access Remote Code Execution", vendors=ms)[0]
    assert "Windows" in tags(title="Elevation of privilege", products=["Microsoft Visual Studio 2022 version 17.12"], vendors=ms)[0]


def test_cross_platform_and_cloud_microsoft_products_are_not_windows():
    ms = ["Microsoft"]
    assert "Windows" not in tags(title="Visual Studio Code Security Feature Bypass Vulnerability", vendors=ms)[0]
    assert "Windows" not in tags(title="Microsoft Edge (Chromium-based) Spoofing Vulnerability", vendors=ms)[0]
    assert "Windows" not in tags(title="Microsoft Partner Center Improper Access Control Vulnerability", vendors=ms)[0]
    assert "Windows" not in tags(title="Office online document flaw", vendors=["LibreOffice"])[0], "only with vendor Microsoft"


def test_summary_phrases_tag_windows_but_the_bare_word_does_not():
    assert "Windows" in tags(title="Thunderbird flaw", summary="This bug only affects Thunderbird on Windows.")[0]
    assert "Windows" in tags(title="Sentinel flaw", summary="Installed on Windows servers, it allows overflow.")[0]
    assert tags(title="Router flaw", summary="lets attackers alter wireless availability windows")[0] == ["Network devices"]
    assert "Windows" not in tags(title="Scheduler bug", summary="during maintenance windows the job runs twice")[0]
