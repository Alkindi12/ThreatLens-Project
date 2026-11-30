"""python -m threatlens.tagging retag|stats --dsn …  (see threatlens/tagging/__init__.py)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone


from psycopg import sql

from .. import db
from . import categories_for, corrections, normalise_vendors, rules

BATCH = 1000
VACUUM_EVERY = 10_000   # rows rewritten between plain VACUUMs: keeps the table from doubling (Neon: 1 GB)


def _db_bytes(conn) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT pg_database_size(current_database()) AS b")
        b = int(cur.fetchone()["b"])
    conn.commit()
    return b


def _vacuum(conn) -> None:
    conn.commit()
    conn.autocommit = True
    try:
        conn.execute("VACUUM items")
    finally:
        conn.autocommit = False


def retag(conn, *, vacuum_every: int = VACUUM_EVERY, ids: list[str] | None = None) -> dict[str, int]:
    """Re-tag stored items (all, or only `ids`) the way every write tags them: rules, the Stage 3
    model and the owner's corrections (tagging.categories_for). Rewrites vendors (normalised) and
    replaces platforms/categories with that output. Only rows that change are written; updated_at
    moves so the next export picks them up. Before 2026-11-25 this used the rules alone and would
    have dropped model tags; `ids` keeps a corrections-only run tiny for Neon data out.

    Every rewritten row leaves its old version behind until VACUUM; re-tagging a whole
    table at once nearly doubled it (demo: 70 -> 111 MB). A plain VACUUM after every
    `vacuum_every` rewritten rows lets later batches reuse that space (issue #18 prep)."""
    r = rules()
    size_before = _db_bytes(conn)
    vacuums = since_vacuum = 0
    now = datetime.now(timezone.utc)
    seen = changed = 0
    pending: list[dict] = []
    with conn.cursor(name="threatlens_retag") as read:
        read.itersize = 2000
        cols = "SELECT id, type, title, summary, vendors, products, platforms, categories, extra FROM items"
        if ids is None:
            read.execute(cols)
        else:
            read.execute(cols + " WHERE id = ANY(%s)", (list(ids),))
        rows = read.fetchall()
    conn.commit()
    with conn.cursor() as cur:
        for row in rows:
            seen += 1
            vendors = normalise_vendors(row["vendors"], r)
            platforms, categories, _ = categories_for(id_=row["id"], type_=str(row["type"]), title=row["title"],
                                                      summary=row["summary"] or "", vendors=vendors,
                                                      products=row["products"], extra=row["extra"], r=r)
            if (vendors, platforms, categories) != (row["vendors"], row["platforms"], row["categories"]):
                changed += 1
                pending.append({"id": row["id"], "v": vendors, "p": platforms, "c": categories, "now": now})
            if len(pending) >= BATCH:
                _flush(cur, pending)
                conn.commit()
                since_vacuum += len(pending)
                pending = []
                if vacuum_every and since_vacuum >= vacuum_every:
                    _vacuum(conn)
                    vacuums += 1
                    since_vacuum = 0
        _flush(cur, pending)
    conn.commit()
    if changed:
        _vacuum(conn)
        vacuums += 1
    return {"items": seen, "changed": changed, "vacuums": vacuums,
            "db_bytes_before": size_before, "db_bytes_after": _db_bytes(conn)}


def _flush(cur, pending) -> None:
    if pending:
        cur.executemany("UPDATE items SET vendors=%(v)s, platforms=%(p)s, categories=%(c)s, updated_at=%(now)s "
                        "WHERE id=%(id)s", pending)


def stats(conn) -> None:
    with conn.cursor() as cur:
        cur.execute("""SELECT count(*) AS n,
                              count(*) FILTER (WHERE platforms <> '{}') AS with_platform,
                              count(*) FILTER (WHERE categories <> '{}') AS with_category,
                              count(*) FILTER (WHERE platforms <> '{}' OR categories <> '{}') AS with_any
                       FROM items""")
        t = cur.fetchone()
        print(f"items {t['n']:,}  with platform {t['with_platform']:,} ({100*t['with_platform']/max(t['n'],1):.0f} %)  "
              f"with category {t['with_category']:,} ({100*t['with_category']/max(t['n'],1):.0f} %)  "
              f"with any {t['with_any']:,} ({100*t['with_any']/max(t['n'],1):.0f} %)")
        for col in ("platforms", "categories"):
            cur.execute(sql.SQL("SELECT tag, count(*) AS n FROM items, unnest({}) tag GROUP BY 1 ORDER BY 2 DESC")
                        .format(sql.Identifier(col)))
            print(f"\n{col}:")
            for r in cur.fetchall():
                print(f"  {r['tag']:<26} {r['n']:>7,}")
    conn.commit()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.tagging")
    ap.add_argument("command", choices=["retag", "stats"])
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"))
    ap.add_argument("--corrected-only", action="store_true",
                    help="retag: only the items in data/tag-corrections.json (a few rows, tiny data out)")
    args = ap.parse_args(argv)
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2
    with db.connect(args.dsn) as conn:
        if args.command == "retag":
            ids = sorted(corrections()) if args.corrected_only else None
            if ids == []:
                print(json.dumps({"items": 0, "changed": 0, "note": "no corrections"}))
            else:
                print(json.dumps(retag(conn, ids=ids)))
        else:
            stats(conn)
    return 0


if __name__ == "__main__":
    sys.exit(main())
