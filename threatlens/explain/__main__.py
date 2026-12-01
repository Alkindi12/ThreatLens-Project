"""Write AI explanations for the most relevant items that have none yet.

    python -m threatlens.explain --dry-run              # show the queue, no model call, no write
    python -m threatlens.explain --sample 5 --out s.json  # call the model, write a file only (no database write)
    python -m threatlens.explain --limit 25 --batch 5   # 5 calls of 5 items each, store the answers
    python -m threatlens.explain --list-models          # which models this key can use

Queue (proposal 7.3, "the model sets the queue"): items with a usable summary and no
explanation, published in the last QUEUE_DAYS days or added to CISA KEV in the last KEV_DAYS,
rejected CVEs left out; exploited first (newest KEV entry first), then news and breaches
(they have no score, so they used to come last and were never reached), then critical, then
highest exploit chance, then score, then newest. Older items are explained on demand (step 4.4).
Each run explains at most --limit items, --batch per model call, so the free quota (counted in
calls) is spread over the day.

Exit code: 0 when the run finished (rejected answers and a reached quota are normal and are
reported), 1 when no call could be made at all (no key, model missing), 2 for a usage error.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .. import db, redact, tagging
from . import (MAX_BATCH, PART_TITLES, PARTS, PROMPT_VERSION, Rejected, advisory_of, arabic_enabled,
               batch_schema, build_batch_prompt, build_prompt, parse_and_validate, parse_batch,
               response_schema, source_hash)
from . import gemini

log = logging.getLogger("threatlens.explain")

QUEUE_DAYS = 14
BUSY_STOP = 2          # stop a batch after this many failed calls in a row (Gemini 503 = busy)
KEV_DAYS = 90          # exploited items: newly added to CISA KEV, not the whole 2018+ catalogue
MIN_SUMMARY_CHARS = 80
QUEUE_SQL = """
SELECT i.id, i.type, i.title, i.summary, i.identifiers, i.published_at, i.severity_label, i.severity_score,
       i.exploited, i.exploited_since, i.exploit_probability, i.products, i.vendors, i.platforms, i.categories,
       i.extra
FROM items i
LEFT JOIN explanations e ON e.item_id = i.id
WHERE e.item_id IS NULL
  AND length(i.summary) >= %(min_summary)s
  AND (i.published_at > now() - make_interval(days => %(days)s)
       OR (i.exploited AND i.exploited_since > current_date - %(kev_days)s))
  AND coalesce(i.extra->>'cve_state', '') <> %(rejected)s
ORDER BY i.exploited DESC, i.exploited_since DESC NULLS LAST, (i.type IN ('news', 'breach')) DESC,
         (i.severity_label = 'critical') DESC,
         i.exploit_probability DESC NULLS LAST, i.severity_score DESC NULLS LAST, i.published_at DESC
LIMIT %(limit)s
"""
STORE_SQL = """
INSERT INTO explanations (item_id, model, prompt_version, source_hash, body, input_tokens, output_tokens)
VALUES (%s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (item_id) DO UPDATE SET created_at = now(), model = EXCLUDED.model,
  prompt_version = EXCLUDED.prompt_version, source_hash = EXCLUDED.source_hash, body = EXCLUDED.body,
  input_tokens = EXCLUDED.input_tokens, output_tokens = EXCLUDED.output_tokens
"""


def queue(conn: psycopg.Connection, limit: int) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(QUEUE_SQL, {"rejected": db.REJECTED, "limit": limit, "days": QUEUE_DAYS,
                                "min_summary": MIN_SUMMARY_CHARS, "kev_days": KEV_DAYS})
        rows = cur.fetchall()
    db.count_read(rows)
    return rows


def known_categories() -> list[str]:
    return [r.tag for r in tagging.rules().categories]


def explain_items(items: list[dict[str, Any]], *, call=None, budget: float | None = None,
                  clock=time.monotonic, batch: int = 1) -> tuple[list[dict[str, Any]], Counter]:
    """Call the model for the items, `batch` items per call; returns (accepted results, outcome
    counts per item). Stops on quota, when the model looks busy, or when `budget` seconds have
    passed (no new call is started), so a workflow step's time limit never throws away answers
    already received. batch=1 sends the single-item prompt, exactly as before."""
    if not 1 <= batch <= MAX_BATCH:
        raise ValueError(f"batch must be 1-{MAX_BATCH}")
    started = clock()
    call = call or gemini.generate
    cats = known_categories()
    arabic = arabic_enabled()
    schema = response_schema(arabic) if batch == 1 else batch_schema(arabic)
    done: list[dict[str, Any]] = []
    counts: Counter = Counter()
    failed_in_a_row = 0
    for start in range(0, len(items), batch):
        group = items[start:start + batch]
        if budget is not None and clock() - started > budget:
            counts["time_stop"] += 1
            log.warning("time budget of %ss used; the rest wait for the next run", budget)
            break
        if failed_in_a_row >= BUSY_STOP:
            counts["busy_stop"] += 1
            log.warning("%d calls failed in a row: the model looks busy; the rest wait for the next run", BUSY_STOP)
            break
        system, user = build_prompt(group[0], cats, arabic=arabic) if batch == 1 else \
            build_batch_prompt(group, cats, arabic=arabic)
        try:
            answer = call(system, user, schema)
        except gemini.QuotaReached:
            counts["quota_reached"] += 1
            log.warning("quota reached after %d item(s); the rest wait for the next run", len(done))
            break
        except gemini.GeminiError as exc:
            counts["failed"] += len(group)
            failed_in_a_row += 1
            log.warning("%s: model call failed: %s", ", ".join(i["id"] for i in group), redact.redact(str(exc)))
            continue
        failed_in_a_row = 0
        if batch == 1:
            try:
                outcomes: list[Any] = [parse_and_validate(answer.text, group[0], cats, arabic=arabic)]
            except Rejected as exc:
                outcomes = [exc]
        else:
            outcomes = parse_batch(answer.text, group, cats, arabic=arabic)
        # token use is per call; each item of the call is booked an equal share
        tin = None if answer.input_tokens is None else answer.input_tokens // len(group)
        tout = None if answer.output_tokens is None else answer.output_tokens // len(group)
        for item, exp in zip(group, outcomes):
            if isinstance(exp, Rejected):
                counts["rejected"] += 1
                log.warning("%s: answer rejected: %s", item["id"], exp)
                continue
            counts["ok"] += 1
            advisory = advisory_of(item)
            done.append({"item_id": item["id"], "model": answer.model, "hash": source_hash(advisory),
                         "body": exp.body(), "input_tokens": tin, "output_tokens": tout, "advisory": advisory})
    return done, counts


def review_markdown(results: list[dict[str, Any]], counts: Counter) -> str:
    """A page for the owner to check samples by eye: what the model saw, then what it wrote.
    Model text is shown in quote blocks; it already passed the no-markup check."""
    lines = ["# Explanation samples", "",
             "Outcomes: " + (", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "none"), ""]
    for r in results:
        a, body = r["advisory"], r["body"]
        lines += [f"## {a['title']}", "",
                  f"`{r['item_id']}` · {a['severity']} · exploited: {a['exploited_in_the_wild']} · "
                  f"model {r['model']} · {r['input_tokens']} in / {r['output_tokens']} out tokens", "",
                  "**What the model was given (summary):**", "", "> " + (a["summary"] or "(empty)"), ""]
        for p in PARTS:
            lines += [f"**{PART_TITLES[p]}**", "", "> " + body["en"][p], ""]
            if body.get("ar"):
                lines += ["> " + body["ar"][p], ""]
        lines += ["Suggested categories: " + (", ".join(body["categories"]) or "none"), "", "---", ""]
    return "\n".join(lines)


def store(conn: psycopg.Connection, results: list[dict[str, Any]]) -> None:
    """Save the answers and mark their items as written (items.updated_at), so the next
    incremental publish re-reads exactly these items with their explanation. last_changed_at
    is not touched: a new explanation is not news about the flaw (no "Updated" badge)."""
    with conn.cursor() as cur:
        for r in results:
            cur.execute(STORE_SQL, (r["item_id"], r["model"], PROMPT_VERSION, r["hash"], Jsonb(r["body"]),
                                    r["input_tokens"], r["output_tokens"]))
        if results:
            cur.execute("UPDATE items SET updated_at = now() WHERE id = ANY(%s)", ([r["item_id"] for r in results],))
    conn.commit()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.explain", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="show the queue only")
    mode.add_argument("--sample", type=int, metavar="N", help="explain N items into --out, no database write")
    mode.add_argument("--list-models", action="store_true")
    ap.add_argument("--limit", type=int, default=25, help="items per run (default 25)")
    ap.add_argument("--batch", type=int, default=5,
                    help=f"items per model call, 1-{MAX_BATCH} (default 5; the free quota counts calls)")
    ap.add_argument("--out", type=Path, help="file for --sample")
    ap.add_argument("--budget", type=float, default=150.0,
                    help="seconds after which no new model call starts (default 150; the hourly step allows 4 minutes)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    redact.install_logging_filter()
    if args.sample is not None and not args.out:
        ap.error("--sample needs --out")
    if args.limit < 1 or (args.sample is not None and args.sample < 1):
        ap.error("counts must be at least 1")
    if not 1 <= args.batch <= MAX_BATCH:
        ap.error(f"--batch must be 1-{MAX_BATCH}")

    try:
        if args.list_models:
            for name in gemini.list_models():
                print(name)
            return 0
        if not args.dry_run:
            gemini.api_key()  # fail before touching the database
    except gemini.GeminiError as exc:
        print(f"explain: {redact.redact(str(exc))}", file=sys.stderr)
        return 1

    limit = args.sample if args.sample is not None else args.limit
    # The database is closed while the model works: a model call can take a minute when Gemini
    # is busy, and Neon ends a connection left idle inside a transaction (seen 2026-11-26).
    with db.connect() as conn:
        items = queue(conn, limit)
    if args.dry_run:
        cats = known_categories()
        for it in items:
            system, user = build_prompt(it, cats)
            print(f"{it['id']:24} {str(it['severity_label']):9} exploited={it['exploited']!s:5} "
                  f"prompt={len(system) + len(user):,} chars")
        print(f"{len(items)} item(s) in the queue (limit {limit})")
        return 0
    results, counts = explain_items(items, budget=args.budget, batch=args.batch)
    if args.sample is not None:
        args.out.write_text(json.dumps(results, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        args.out.with_suffix(".md").write_text(review_markdown(results, counts), encoding="utf-8")
    elif results:
        with db.connect() as conn:
            store(conn, results)
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "nothing to do"
    tokens = sum((r["input_tokens"] or 0) + (r["output_tokens"] or 0) for r in results)
    print(f"explain: {len(items)} queued, {summary}, {tokens:,} tokens"
          + (f", written to {args.out}" if args.sample is not None else ", stored"))
    if counts and not counts["ok"] and counts["failed"] + counts["busy_stop"] >= 1 and not counts["rejected"]:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
