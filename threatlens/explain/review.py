"""Stage 4 steps 4.5 and 4.6: check the AI explanations against the rest of the system.

    python -m threatlens.explain.review crosscheck --out review/     # AI tags vs item tags (read only)
    python -m threatlens.explain.review ratings my-ratings.json      # owner's thumbs up/down + gate G4

crosscheck (proposal 7.3, "the assistant checks the model"): for every explained item, the
categories the AI suggested are compared with the item's own tags (rules + category model +
owner corrections). Agreement is reported per tag; each disagreement is listed in a CSV so the
owner can confirm a missing tag in tagging/data/tag-corrections.json (the training data). The
AI's tags are never applied by themselves.

ratings: the file the feed page exports ("Export my ratings", kept in the owner's browser).
Gate G4 (proposal section 12): in a hand check of at least 50 explanations, at least 90 % contain
no fact missing from their sources, and all carry source links. A rating "down" with the reason
"wrong" (a wrong or invented fact) fails that check; other reasons are quality notes.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from psycopg.rows import dict_row

from .. import db

G4_MIN_RATED = 50
G4_MIN_PASS = 0.90
REASONS = {"wrong": "wrong or invented fact", "missing": "important information missing",
           "unclear": "unclear or too technical", "other": "other"}
MAX_RATINGS = 5000

CROSSCHECK_SQL = """
SELECT e.item_id, i.title, i.categories AS item_tags, e.body->'categories' AS ai_tags, e.model, e.created_at
FROM explanations e JOIN items i ON i.id = e.item_id
ORDER BY e.created_at DESC
"""


@dataclass
class Crosscheck:
    items: int = 0
    agree: int = 0
    per_tag: dict[str, Counter] = field(default_factory=dict)   # tag -> both / ai_only / item_only
    rows: list[dict[str, Any]] = field(default_factory=list)    # disagreements

    @property
    def agreement(self) -> float | None:
        return self.agree / self.items if self.items else None


def compare(rows: list[dict[str, Any]], known: set[str]) -> Crosscheck:
    """Item tags vs AI tags, known categories only (an item's tags also hold the rules' other kinds)."""
    out = Crosscheck()
    for r in rows:
        ai = {t for t in (r.get("ai_tags") or []) if isinstance(t, str) and t in known}
        mine = {t for t in (r.get("item_tags") or []) if t in known}
        out.items += 1
        for t in ai | mine:
            c = out.per_tag.setdefault(t, Counter())
            c["both" if t in ai and t in mine else "ai_only" if t in ai else "item_only"] += 1
        if ai == mine:
            out.agree += 1
        else:
            out.rows.append({"item_id": r["item_id"], "title": r.get("title") or "",
                             "ai_only": "; ".join(sorted(ai - mine)), "item_only": "; ".join(sorted(mine - ai)),
                             "model": r.get("model") or ""})
    return out


def crosscheck_markdown(c: Crosscheck) -> str:
    if not c.items:
        return "# Tag cross-check\n\nNo explained items yet.\n"
    lines = ["# Tag cross-check: AI suggestions vs item tags", "",
             f"{c.items} explained items; tags agree exactly on {c.agree} ({c.agreement:.0%}).", "",
             "| Tag | Both | AI only | Item only |", "| --- | ---: | ---: | ---: |"]
    for tag, n in sorted(c.per_tag.items(), key=lambda kv: -sum(kv[1].values())):
        lines.append(f"| {tag} | {n['both']} | {n['ai_only']} | {n['item_only']} |")
    lines += ["", "\"AI only\": the AI saw this tag, our tagging did not (a candidate for tag-corrections.json).",
              "\"Item only\": our tagging set it, the AI did not (a possible false tag, or the AI was cautious).",
              f"Disagreements: {len(c.rows)} (crosscheck.csv)."]
    return "\n".join(lines) + "\n"


def write_crosscheck(c: Crosscheck, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "crosscheck.md").write_text(crosscheck_markdown(c), encoding="utf-8")
    with (out / "crosscheck.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["item_id", "title", "ai_only", "item_only", "model"])
        w.writeheader()
        for row in c.rows:
            # a title is source text: keep a spreadsheet from reading it as a formula
            w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in row.items()})


@dataclass
class RatingReport:
    rated: int
    up: int
    down: Counter
    failed: list[str]

    @property
    def pass_rate(self) -> float | None:
        return (self.rated - len(self.failed)) / self.rated if self.rated else None

    @property
    def g4(self) -> bool:
        return self.rated >= G4_MIN_RATED and (self.pass_rate or 0) >= G4_MIN_PASS


def read_ratings(raw: Any) -> RatingReport:
    """Check the exported file (it comes from a browser: data, validated, nothing executed)."""
    if not isinstance(raw, dict) or raw.get("format") != "threatlens-ratings-1" or not isinstance(raw.get("ratings"), dict):
        raise ValueError("not a ThreatLens ratings file (format threatlens-ratings-1)")
    ratings = raw["ratings"]
    if len(ratings) > MAX_RATINGS:
        raise ValueError(f"more than {MAX_RATINGS} ratings")
    up, down, failed = 0, Counter(), []
    rated = 0
    for item_id, r in ratings.items():
        if not isinstance(item_id, str) or not isinstance(r, dict) or r.get("r") not in ("up", "down"):
            continue
        if r.get("source") != "site":
            continue    # only the published (hourly) summaries count for G4, not ones made in a browser
        rated += 1
        if r["r"] == "up":
            up += 1
            continue
        why = r.get("why") if r.get("why") in REASONS else "other"
        down[why] += 1
        if why == "wrong":
            failed.append(item_id)
    return RatingReport(rated=rated, up=up, down=down, failed=failed)


def ratings_markdown(rep: RatingReport) -> str:
    lines = ["# Explanation ratings and gate G4", "",
             f"Rated published summaries: {rep.rated} (thumbs up {rep.up}, down {sum(rep.down.values())})."]
    for why, n in rep.down.most_common():
        lines.append(f"- down, {REASONS[why]}: {n}")
    if rep.rated:
        lines += ["", f"No wrong or invented fact: {rep.rated - len(rep.failed)} of {rep.rated} ({rep.pass_rate:.0%}); "
                  f"target {G4_MIN_PASS:.0%} of at least {G4_MIN_RATED}."]
    lines += ["Source links: every published summary sits above the item's own stored sources (by design).", "",
              f"Gate G4: {'PASS' if rep.g4 else 'not met yet'}"
              + ("" if rep.rated >= G4_MIN_RATED else f" (rate {G4_MIN_RATED - rep.rated} more)")]
    if rep.failed:
        lines += ["", "Summaries with a wrong fact (look at these first): " + ", ".join(sorted(rep.failed))]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.explain.review", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("crosscheck", help="AI tags vs item tags (reads the database, writes nothing there)")
    c.add_argument("--out", type=Path, required=True, help="folder for crosscheck.md and crosscheck.csv")
    r = sub.add_parser("ratings", help="report on an exported ratings file, with gate G4")
    r.add_argument("file", type=Path)
    args = ap.parse_args(argv)

    if args.cmd == "ratings":
        try:
            rep = read_ratings(json.loads(args.file.read_text(encoding="utf-8")))
        except (OSError, ValueError) as exc:
            print(f"ratings: {exc}", file=sys.stderr)
            return 1
        print(ratings_markdown(rep), end="")
        return 0

    from . import __main__ as cli   # known categories live with the explain command
    with db.connect() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute(CROSSCHECK_SQL)
            rows = cur.fetchall()
        db.count_read(rows)
    result = compare(rows, set(cli.known_categories()))
    write_crosscheck(result, args.out)
    print(crosscheck_markdown(result), end="")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
