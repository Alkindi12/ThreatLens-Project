"""Stage 3 step 3.5: owner tag corrections (data/tag-corrections.json) in apply(), retag and training."""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from threatlens import db, tagging
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.tagging import RuleError, catmodel
from threatlens.tagging.__main__ import main as tagging_main
from threatlens.tagging.__main__ import retag

T0 = datetime(2026, 11, 25, tzinfo=timezone.utc)
FMT = tagging.CORRECTIONS_FORMAT


def write(tmp_path, corrections, fmt=FMT):
    p = tmp_path / "tag-corrections.json"
    p.write_text(json.dumps({"format": fmt, "corrections": corrections}))
    return p


@pytest.fixture
def fixes(monkeypatch):
    """Use these corrections (and no model) for the test."""
    def use(corr):
        monkeypatch.setattr(tagging, "corrections", lambda: {
            k: tagging.Correction(tuple(v.get("add", [])), tuple(v.get("remove", []))) for k, v in corr.items()})
    monkeypatch.setattr(catmodel, "load", lambda path=catmodel.PATH: None)
    return use


def cve(n=1, title="Flaw", cwes=None):
    return Item(id=item_id(cve=f"CVE-2026-{n:04d}"), type=ItemType.VULNERABILITY, title=title,
                identifiers=[f"CVE-2026-{n:04d}"], published_at=T0, extra={"cwes": cwes} if cwes else {},
                sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=T0)])


def test_shipped_file_loads():
    assert isinstance(tagging.load_corrections(), dict)


def test_load_checks_every_entry(tmp_path):
    ok = tagging.load_corrections(write(tmp_path, {"cve:CVE-2026-0001": {"add": ["Injection"], "remove": ["Phishing"]}}))
    assert ok["cve:CVE-2026-0001"] == tagging.Correction(("Injection",), ("Phishing",))
    assert tagging.load_corrections(tmp_path / "missing.json") == {}
    for bad in ({"cve:CVE-1": {"add": ["Not a tag"]}},
                {"cve:CVE-1": {"add": ["Injection"], "remove": ["Injection"]}},
                {"cve:CVE-1": {}},
                {"no colon": {"add": ["Injection"]}},
                {"cve:<script>": {"add": ["Injection"]}},
                {"cve:CVE-1": {"add": "Injection"}}):
        with pytest.raises(RuleError):
            tagging.load_corrections(write(tmp_path, bad))
    with pytest.raises(RuleError):
        tagging.load_corrections(write(tmp_path, {}, fmt="other"))


def test_apply_adds_and_removes_even_stored_tags(fixes):
    fixes({"cve:CVE-2026-0001": {"add": ["Injection"], "remove": ["Memory corruption", "Phishing"]}})
    item = cve(1, cwes=["CWE-416"]).model_copy(update={"categories": ["Phishing", "Denial of service"]})
    out = tagging.apply(item)
    assert out.categories == ["Denial of service", "Injection"], "rule tag and stored tag removed, added one kept"
    other = tagging.apply(cve(2, cwes=["CWE-416"]))
    assert other.categories == ["Memory corruption"], "other items are untouched"


def test_corrected_item_stays_corrected_through_writes(conn, fixes):
    fixes({"cve:CVE-2026-0001": {"remove": ["Memory corruption"]}})
    db.upsert_items(conn, [cve(1, cwes=["CWE-416"])], now=T0)
    db.upsert_items(conn, [cve(1, title="Flaw (updated)", cwes=["CWE-416"])], now=T0)
    with conn.cursor() as cur:
        cur.execute("SELECT categories FROM items")
        assert cur.fetchone()["categories"] == []


def test_retag_uses_rules_model_and_corrections_and_can_touch_only_corrected_items(conn, fixes, monkeypatch):
    db.upsert_items(conn, [cve(1, cwes=["CWE-79"]), cve(2, cwes=["CWE-79"])], now=T0)
    with conn.cursor() as cur:
        cur.execute("UPDATE items SET categories='{}'")
    conn.commit()
    fixes({"cve:CVE-2026-0001": {"add": ["Zero-day"]}})
    out = retag(conn, ids=["cve:CVE-2026-0001"])
    assert (out["items"], out["changed"]) == (1, 1), "only the corrected item is read"
    with conn.cursor() as cur:
        cur.execute("SELECT id, categories FROM items ORDER BY id")
        rows = {r["id"]: r["categories"] for r in cur.fetchall()}
    assert rows == {"cve:CVE-2026-0001": ["Cross-site scripting", "Zero-day"], "cve:CVE-2026-0002": []}
    # a model tag survives a full retag now (before 2026-11-25 retag used the rules alone)
    m = catmodel.parse(json.dumps({"format": catmodel.FORMAT, "classes": ["Injection"], "thresholds": [0.5],
                                   "intercepts": [5.0], "scale": 1.0, "terms": {"flaw": [1.0, 0]}}).encode(),
                       [r.tag for r in tagging.rules().categories])
    monkeypatch.setattr(catmodel, "load", lambda path=catmodel.PATH: m)
    retag(conn)
    with conn.cursor() as cur:
        cur.execute("SELECT categories FROM items WHERE id='cve:CVE-2026-0002'")
        assert cur.fetchone()["categories"] == ["Cross-site scripting", "Injection"]


def test_corrected_only_cli_with_no_corrections_reads_nothing(capsys, fixes, monkeypatch):
    fixes({})
    monkeypatch.setattr(db, "connect", lambda dsn: _Null())   # a connection that would fail on any query
    assert tagging_main(["retag", "--corrected-only", "--dsn", "postgresql://x"]) == 0
    assert json.loads(capsys.readouterr().out)["note"] == "no corrections"


class _Null:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_worker_category_list_matches_the_rule_file():
    """The admin page offers exactly the categories in categories.json, in the same order."""
    js = (Path(__file__).parent.parent / "ops" / "trigger-worker.js").read_text()
    m = re.search(r"const CATEGORIES = (\[[^\]]*\]);", js)
    assert m, "ops/trigger-worker.js must define CATEGORIES"
    assert json.loads(m.group(1)) == [r.tag for r in tagging.rules().categories]
