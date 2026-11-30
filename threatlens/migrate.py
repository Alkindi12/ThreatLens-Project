"""Apply sql/*.sql in name order, once each.

    python -m threatlens.migrate            # uses DATABASE_URL
    python -m threatlens.migrate --dsn ...
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import psycopg

SQL_DIR = Path(__file__).resolve().parent.parent / "sql"


def apply_migrations(dsn: str, sql_dir: Path = SQL_DIR) -> list[str]:
    applied: list[str] = []
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """CREATE TABLE IF NOT EXISTS schema_migrations (
                     name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"""
            )
            cur.execute("SELECT name FROM schema_migrations")
            done = {r[0] for r in cur.fetchall()}
            for path in sorted(sql_dir.glob("*.sql")):
                if path.name in done:
                    continue
                cur.execute(path.read_text(encoding="utf-8"))
                cur.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (path.name,))
                applied.append(path.name)
        conn.commit()
    return applied


def main(argv: list[str] | None = None) -> int:
    import os

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"))
    args = ap.parse_args(argv)
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2
    applied = apply_migrations(args.dsn)
    print("applied: " + (", ".join(applied) if applied else "nothing (up to date)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
