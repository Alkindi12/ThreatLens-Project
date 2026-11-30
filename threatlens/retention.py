"""Keep the database small: remove old items that are already archived (issue #24).

    python -m threatlens.retention --manifest site/data/manifest.json            # if due
    python -m threatlens.retention --manifest site/data/manifest.json --force    # now
    python -m threatlens.retention --manifest site/data/manifest.json --dry-run  # count only
    python -m threatlens.retention --manifest m.json --dry-run --as-of 2026-12-20T00:00:00Z  # count, as if then
    python -m threatlens.retention --vacuum-full      # owner, by hand: give freed space back

The page reads static files, not the database. The database only needs recent items
(change detection, the 90-day feed). Older items live on in the month files
(months/YYYY-MM.json), which this module never touches.

An item is removed when ALL of these hold:
  - published more than RETENTION_DAYS ago (default 90) and no visible change for
    30 days (or for the window, if that is shorter);
  - not exploited: exploited items are kept whatever their age;
  - the last PUBLISHED manifest lists it in the same month, and its last write is not
    newer than that manifest's cursor, so its archived copy is up to date. Pass the
    manifest downloaded from the release, never one written by this run's export.
Removed ids go to `retired_items`, so collectors ignore them unless they become
exploited (see threatlens.db).

When it runs (the hourly workflow calls it; it decides): once every 7 days, or at once
when the database file is over 70 % of the quota (default 1 GB, Neon Free) AND the
estimated used space is too (plain VACUUM makes freed space reusable but does not
shrink the file). Under size pressure the window halves, 90 -> 45 -> 22 days, until
the estimate is under 60 %. If it is still over, it says so: then run --vacuum-full
by hand with the owner login (it locks the table and briefly needs the table's size
again in free space).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from . import db
from .publish import FORMAT, month_of
from .redact import install_logging_filter

log = logging.getLogger(__name__)

RETENTION_DAYS = int(os.environ.get("THREATLENS_RETENTION_DAYS", "90"))
CHANGED_DAYS = 30
MIN_WINDOW_DAYS = 22
QUOTA_BYTES = int(os.environ.get("THREATLENS_DB_QUOTA_BYTES", str(1_000_000_000)))
SOFT_LIMIT = 0.70        # start a size clean-up above this share of the quota
TARGET = 0.60            # ... and halve the window until under this
EVERY = timedelta(days=7)
BATCH = 1000
ROW_OVERHEAD = 1.25      # heap pages hold more than the sum of row sizes: headers, line pointers, fill


@dataclass
class Published:
    """What the last published manifest proves is archived."""
    cursor: datetime
    item_month: dict[str, str]


def read_manifest(path: Path) -> Published | None:
    """The published manifest, or None when there is none or it cannot be trusted."""
    try:
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("item_month"), dict):
        return None
    try:
        cursor = datetime.fromisoformat(str(doc["cursor"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return None
    if cursor.tzinfo is None:
        return None
    return Published(cursor=cursor, item_month={str(k): str(v) for k, v in doc["item_month"].items()})


def _one(cur: psycopg.Cursor) -> Any:
    row = cur.fetchone()
    return next(iter(row.values())) if isinstance(row, dict) else row[0]


def db_bytes(conn: psycopg.Connection) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT pg_database_size(current_database())")
        n = _one(cur)
    conn.commit()
    return int(n)


def used_bytes(conn: psycopg.Connection) -> int:
    """Estimate of the space really in use: the file size minus free space inside the items
    table that VACUUM has made reusable. Reads every row's size inside the server (no rows
    leave it); call only when the file size is already over the soft limit."""
    with conn.cursor() as cur:
        cur.execute("""SELECT pg_database_size(current_database()) AS file,
                              pg_table_size('items') AS tbl,
                              (SELECT coalesce(sum(pg_column_size(i.*)), 0) FROM items i) AS live""")
        r = cur.fetchone()
    conn.commit()
    free = max(0, int(r["tbl"]) - int(int(r["live"]) * ROW_OVERHEAD))
    return int(r["file"]) - free


def due(conn: psycopg.Connection, now: datetime) -> tuple[str | None, int]:
    """('weekly' | 'size' | None, database file bytes)."""
    size = db_bytes(conn)
    if size > SOFT_LIMIT * QUOTA_BYTES and used_bytes(conn) > SOFT_LIMIT * QUOTA_BYTES:
        return "size", size
    with conn.cursor() as cur:
        cur.execute("SELECT max(ran_at) AS last FROM retention_log")
        last = cur.fetchone()["last"]
    conn.commit()
    if last is None or now - last >= EVERY:
        return "weekly", size
    return None, size


def candidates(conn: psycopg.Connection, published: Published, window_days: int, now: datetime) -> list[str]:
    """Ids that may be removed with this window. Only ids and dates leave the database."""
    with conn.cursor() as cur:
        cur.execute(
            """SELECT id, published_at FROM items
               WHERE published_at < %s AND last_changed_at < %s AND NOT exploited AND updated_at <= %s""",
            (now - timedelta(days=window_days), now - timedelta(days=min(CHANGED_DAYS, window_days)),
             published.cursor),
        )
        rows = cur.fetchall()
    conn.commit()
    return [r["id"] for r in rows if published.item_month.get(r["id"]) == month_of(r["published_at"])]


def remove(conn: psycopg.Connection, ids: list[str], published: Published) -> int:
    """Delete and remember. Conditions are checked again in the DELETE, so a row written or
    newly exploited since the candidates were read is kept."""
    removed = 0
    with conn.cursor() as cur:
        for i in range(0, len(ids), BATCH):
            cur.execute("DELETE FROM items WHERE id = ANY(%s) AND NOT exploited AND updated_at <= %s RETURNING id",
                        (ids[i:i + BATCH], published.cursor))
            gone = [r["id"] for r in cur.fetchall()]
            if gone:
                cur.execute("INSERT INTO retired_items (id) SELECT unnest(%s::text[]) ON CONFLICT DO NOTHING", (gone,))
            removed += len(gone)
    conn.commit()
    return removed


def vacuum(conn: psycopg.Connection, *, full: bool = False) -> None:
    conn.commit()
    conn.autocommit = True
    try:
        conn.execute("VACUUM (FULL, ANALYZE) items" if full else "VACUUM (ANALYZE) items")
    finally:
        conn.autocommit = False


@dataclass
class Report:
    status: str                       # 'not-due', 'no-manifest', 'dry-run', 'done', 'over-target'
    reason: str | None = None
    window_days: int | None = None
    deleted: int = 0
    would_delete: int | None = None
    db_bytes_before: int | None = None
    used_bytes_after: int | None = None
    passes: list[dict[str, int]] = field(default_factory=list)


def run(conn: psycopg.Connection, manifest: Path | None, *, now: datetime | None = None,
        force: bool = False, dry_run: bool = False) -> Report:
    now = now or datetime.now(timezone.utc)
    reason, size = due(conn, now)
    if force:
        reason = reason or "manual"
    if reason is None:
        return Report(status="not-due", db_bytes_before=size)
    published = read_manifest(manifest) if manifest else None
    if published is None:
        log.warning("retention: no published manifest to prove items are archived; nothing removed")
        return Report(status="no-manifest", reason=reason, db_bytes_before=size)

    window = RETENTION_DAYS
    if dry_run:
        return Report(status="dry-run", reason=reason, window_days=window, db_bytes_before=size,
                      would_delete=len(candidates(conn, published, window, now)))

    report = Report(status="done", reason=reason, window_days=window, db_bytes_before=size)
    while True:
        n = remove(conn, candidates(conn, published, window, now), published)
        report.deleted += n
        report.window_days = window
        vacuum(conn)
        report.used_bytes_after = used_bytes(conn)
        report.passes.append({"window_days": window, "deleted": n, "used_bytes": report.used_bytes_after})
        if reason != "size" or report.used_bytes_after <= TARGET * QUOTA_BYTES:
            break
        if window <= MIN_WINDOW_DAYS:
            report.status = "over-target"
            log.warning("retention: still over %d %% of the quota at a %d-day window; run --vacuum-full by hand, "
                        "or check the restore window in the Neon console", int(TARGET * 100), window)
            break
        window //= 2
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO retention_log (ran_at, reason, window_days, deleted, db_bytes_before, used_bytes_after, notes)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (now, reason, report.window_days, report.deleted, size, report.used_bytes_after,
                     Jsonb({"status": report.status, "passes": report.passes})))
    conn.commit()
    return report


def _utc(text: str) -> datetime:
    """An ISO time with a time zone, as UTC (argparse type for --as-of)."""
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError("use an ISO time such as 2026-12-20T00:00:00Z") from None
    if t.tzinfo is None:
        raise argparse.ArgumentTypeError("give a time zone, e.g. a trailing Z for UTC")
    return t.astimezone(timezone.utc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.retention", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", type=Path, help="manifest.json of the last PUBLISHED files")
    ap.add_argument("--force", action="store_true", help="run now even if not due")
    ap.add_argument("--dry-run", action="store_true", help="count what would be removed; change nothing")
    ap.add_argument("--as-of", type=_utc, metavar="ISO-TIME",
                    help="with --dry-run only: count as if it were this time (UTC, e.g. 2026-12-20T00:00:00Z)")
    ap.add_argument("--vacuum-full", action="store_true",
                    help="rewrite the items table to give freed space back (owner login; locks the table)")
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"), help="database URL (default: $DATABASE_URL)")
    args = ap.parse_args(argv)
    if args.as_of and not args.dry_run:
        ap.error("--as-of works only with --dry-run")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    install_logging_filter()
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2
    with db.connect(args.dsn) as conn:
        if args.vacuum_full:
            before = db_bytes(conn)
            vacuum(conn, full=True)
            print(json.dumps({"status": "vacuum-full", "db_bytes_before": before, "db_bytes_after": db_bytes(conn)}))
            return 0
        report = run(conn, args.manifest, now=args.as_of, force=args.force, dry_run=args.dry_run)
    print(json.dumps(asdict(report)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
