"""Stage 4 steps 4.5/4.6: tag cross-check and the owner's ratings (gate G4)."""
import csv
import json

import pytest

from threatlens.explain import review
from threatlens.explain import __main__ as cli

KNOWN = {"Remote code execution", "Injection", "Denial of service"}


def test_compare_counts_agreement_and_lists_disagreements():
    rows = [
        {"item_id": "a", "title": "A", "item_tags": ["Injection"], "ai_tags": ["Injection"], "model": "m"},
        {"item_id": "b", "title": "=HYPERLINK(1)", "item_tags": ["Injection", "Linux"],
         "ai_tags": ["Remote code execution", "Made up"], "model": "m"},
        {"item_id": "c", "title": "C", "item_tags": [], "ai_tags": None, "model": "m"},
    ]
    c = review.compare(rows, KNOWN)
    assert (c.items, c.agree) == (3, 2) and c.agreement == pytest.approx(2 / 3)
    assert c.per_tag["Injection"] == {"both": 1, "item_only": 1}
    assert c.per_tag["Remote code execution"] == {"ai_only": 1}
    assert "Made up" not in c.per_tag and "Linux" not in c.per_tag, "only known category tags are compared"
    assert c.rows == [{"item_id": "b", "title": "=HYPERLINK(1)", "ai_only": "Remote code execution",
                       "item_only": "Injection", "model": "m"}]


def test_crosscheck_files(tmp_path):
    c = review.compare([{"item_id": "b", "title": "=cmd", "item_tags": ["Injection"], "ai_tags": [], "model": "m"}], KNOWN)
    review.write_crosscheck(c, tmp_path)
    assert "agree exactly on 0 (0%)" in (tmp_path / "crosscheck.md").read_text()
    row = next(csv.DictReader((tmp_path / "crosscheck.csv").open()))
    assert row["title"] == "'=cmd", "a title cannot run as a spreadsheet formula"
    assert "No explained items yet" in review.crosscheck_markdown(review.Crosscheck())


def ratings_file(n_up, n_wrong, n_unclear=0, browser=0):
    r = {}
    for i in range(n_up):
        r[f"u{i}"] = {"r": "up", "source": "site"}
    for i in range(n_wrong):
        r[f"w{i}"] = {"r": "down", "why": "wrong", "source": "site"}
    for i in range(n_unclear):
        r[f"c{i}"] = {"r": "down", "why": "unclear", "source": "site"}
    for i in range(browser):
        r[f"b{i}"] = {"r": "down", "why": "wrong", "source": "browser"}
    r["junk"] = {"r": "meh"}
    return {"format": "threatlens-ratings-1", "exported": "x", "ratings": r}


def test_g4_passes_at_90_percent_of_50():
    rep = review.read_ratings(ratings_file(43, 5, 2, browser=7))
    assert rep.rated == 50 and rep.pass_rate == pytest.approx(0.9) and rep.g4
    assert rep.down == {"wrong": 5, "unclear": 2}, "browser-made summaries do not count for G4"
    text = review.ratings_markdown(rep)
    assert "Gate G4: PASS" in text and "w0" in text


def test_g4_not_met_with_too_few_or_too_many_wrong():
    assert not review.read_ratings(ratings_file(40, 0)).g4
    assert "rate 10 more" in review.ratings_markdown(review.read_ratings(ratings_file(40, 0)))
    assert not review.read_ratings(ratings_file(44, 6)).g4
    assert review.read_ratings({"format": "threatlens-ratings-1", "ratings": {}}).pass_rate is None


@pytest.mark.parametrize("raw", [[], {"format": "other", "ratings": {}}, {"format": "threatlens-ratings-1"},
                                 {"format": "threatlens-ratings-1", "ratings": {str(i): {} for i in range(5001)}}])
def test_bad_rating_files_are_refused(raw):
    with pytest.raises(ValueError):
        review.read_ratings(raw)


def test_ratings_command(tmp_path, capsys):
    f = tmp_path / "r.json"
    f.write_text(json.dumps(ratings_file(50, 0)))
    assert review.main(["ratings", str(f)]) == 0 and "PASS" in capsys.readouterr().out
    f.write_text("{not json")
    assert review.main(["ratings", str(f)]) == 1


def test_crosscheck_command_reads_the_database(conn, dsn, monkeypatch, tmp_path, capsys):
    from datetime import datetime, timezone

    from threatlens import db
    from threatlens.model import Item, ItemType, SourceRef, item_id

    now = datetime.now(timezone.utc)
    it = Item(id=item_id(cve="CVE-2026-00001"), type=ItemType.VULNERABILITY, title="t", summary="s",
              identifiers=["CVE-2026-00001"], published_at=now, categories=["Injection"],
              sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=now)])
    db.upsert_items(conn, [it])
    cli.store(conn, [{"item_id": it.id, "model": "m", "hash": "h", "input_tokens": 1, "output_tokens": 1,
                      "body": {"en": {}, "categories": ["Injection"]}}])
    monkeypatch.setenv("DATABASE_URL", dsn)
    assert review.main(["crosscheck", "--out", str(tmp_path)]) == 0
    assert "agree exactly on 1 (100%)" in capsys.readouterr().out
