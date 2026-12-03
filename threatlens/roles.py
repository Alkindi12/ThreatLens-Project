"""Least-privilege database logins (issue #37).

    python -m threatlens.roles setup --dsn <owner's DATABASE_URL>

Creates (or updates) two logins next to the owner that runs migrations:

    threatlens_collector   read, add and update items, source_state and runs; nothing else
                           (no DELETE, no DROP, no CREATE): used by `threatlens.run` and re-tagging
    threatlens_reader      read only: used by `threatlens.publish`, `threatlens.backup dump` and
                           anything that displays data
    threatlens_retention   read items, delete old ones, record them in retired_items and
                           retention_log, VACUUM items (PostgreSQL 17+: MAINTAIN); nothing
                           else: used by `threatlens.retention` (issue #24)

No passwords are set here and none are ever written in this repository. A login without a
password cannot be used: the owner sets each one in the database's own console (Neon: Roles
page) or with ALTER ROLE … PASSWORD in their own session, then stores the resulting address
as a GitHub secret. Run `setup` again after a migration adds a table.

    python -m threatlens.roles check

Tries each limited login from its own secret (COLLECTOR_, READER_, RETENTION_DATABASE_URL):
logs in, confirms who it is and that it can read the items table. Writes nothing. Exits 1
if any login is missing or fails, so the hourly update is only switched on after all three
work (issue #18). It never prints an address or a password.
"""

from __future__ import annotations

import argparse
import os
import sys

import psycopg
from psycopg import sql

from threatlens.redact import redact

COLLECTOR = "threatlens_collector"
READER = "threatlens_reader"
RETENTION = "threatlens_retention"
WRITE_TABLES = ("items", "source_state", "runs", "explanations")
READ_ONLY_TABLES = ("retired_items", "retention_log")   # collector and reader: read only
SEQUENCES = ("runs_id_seq",)


def setup(conn: psycopg.Connection) -> list[str]:
    """Create the two roles if missing and (re)apply their grants. Idempotent. Returns what was done."""
    done: list[str] = []
    with conn.cursor() as cur:
        cur.execute("SELECT current_database()")
        database = _first(cur)
        for role in (COLLECTOR, READER, RETENTION):
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,))
            if cur.fetchone() is None:
                cur.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT")
                            .format(sql.Identifier(role)))
                done.append(f"created {role}")
            cur.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), sql.Identifier(role)))
            cur.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
        # nobody but the owner may create objects in the schema
        cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        for table in WRITE_TABLES:
            cur.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE ON {} TO {}").format(sql.Identifier(table), sql.Identifier(COLLECTOR)))
            cur.execute(sql.SQL("REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON {} FROM {}").format(
                sql.Identifier(table), sql.Identifier(COLLECTOR)))
            cur.execute(sql.SQL("GRANT SELECT ON {} TO {}").format(sql.Identifier(table), sql.Identifier(READER)))
        for table in READ_ONLY_TABLES:
            for role in (COLLECTOR, READER):
                cur.execute(sql.SQL("GRANT SELECT ON {} TO {}").format(sql.Identifier(table), sql.Identifier(role)))
        for seq in SEQUENCES:
            cur.execute(sql.SQL("GRANT USAGE, SELECT ON SEQUENCE {} TO {}").format(sql.Identifier(seq), sql.Identifier(COLLECTOR)))
        # AI usage log (1.2, migration 008): the collector adds rows and drops its own old ones
        cur.execute(sql.SQL("GRANT SELECT, INSERT, DELETE ON ai_calls TO {}").format(sql.Identifier(COLLECTOR)))
        cur.execute(sql.SQL("GRANT USAGE, SELECT ON SEQUENCE ai_calls_id_seq TO {}").format(sql.Identifier(COLLECTOR)))
        cur.execute(sql.SQL("GRANT SELECT ON ai_calls TO {}").format(sql.Identifier(READER)))
        # backups (#15) run as the reader: pg_dump also reads the migration list and the counters
        rd = sql.Identifier(READER)
        cur.execute(sql.SQL("GRANT SELECT ON schema_migrations TO {}").format(rd))
        for seq in ("runs_id_seq", "retention_log_id_seq", "ai_calls_id_seq"):
            cur.execute(sql.SQL("GRANT SELECT ON SEQUENCE {} TO {}").format(sql.Identifier(seq), rd))
        # retention: remove archived items, nothing more
        r = sql.Identifier(RETENTION)
        cur.execute(sql.SQL("GRANT SELECT, DELETE ON items TO {}").format(r))
        cur.execute(sql.SQL("REVOKE INSERT, UPDATE, TRUNCATE, REFERENCES, TRIGGER ON items FROM {}").format(r))
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON retired_items TO {}").format(r))
        cur.execute(sql.SQL("GRANT SELECT, INSERT ON retention_log TO {}").format(r))
        cur.execute(sql.SQL("GRANT USAGE, SELECT ON SEQUENCE retention_log_id_seq TO {}").format(r))
        cur.execute("SELECT current_setting('server_version_num')::int")
        if int(_first(cur)) >= 170000:
            cur.execute(sql.SQL("GRANT MAINTAIN ON items TO {}").format(r))
        done.append(f"grants applied on {', '.join(WRITE_TABLES + READ_ONLY_TABLES)}")
    conn.commit()
    return done


LOGIN_SECRETS = {COLLECTOR: "COLLECTOR_DATABASE_URL", READER: "READER_DATABASE_URL",
                 RETENTION: "RETENTION_DATABASE_URL"}


def check_login(role: str, dsn: str | None, timeout: int = 15) -> tuple[bool, str]:
    """Log in with `dsn` and confirm it is `role` and can read items. Read only. Never echoes the address."""
    if not dsn or not dsn.strip():
        return False, "not set"
    if not dsn.startswith(("postgresql://", "postgres://")):
        first = dsn.strip().split(None, 1)[0].upper()
        if first in ("CREATE", "ALTER", "GRANT", "DROP", "SELECT"):
            return False, "holds SQL text, not a database address"
        return False, "not a database address (must start with postgresql://)"
    try:
        with psycopg.connect(dsn, connect_timeout=timeout, autocommit=True) as conn, conn.cursor() as cur:
            cur.execute("SELECT current_user")
            who = _first(cur)
            if who != role:
                return False, f"logs in as {who}, expected {role}"
            cur.execute("SELECT 1 FROM items LIMIT 1")
            cur.fetchall()
    except (psycopg.errors.InsufficientPrivilege, psycopg.errors.UndefinedTable):
        return False, "logs in, but cannot read items (run maintenance roles-setup)"
    except psycopg.ProgrammingError:   # the address could not be parsed; its message repeats the address
        return False, "the address cannot be read (bad characters in it?)"
    except psycopg.Error as e:
        msg = str(e)
        if "password authentication failed" in msg:
            return False, "wrong password, or that login does not exist (the database refused it)"
        if "does not exist" in msg and "role" in msg:
            return False, "that login does not exist on the database"
        lines = [ln for ln in redact(msg).splitlines() if "Network is unreachable" not in ln]
        return False, (lines[0] if lines else "connection failed")[:300]
    return True, "OK"


def check(env: dict[str, str] | None = None) -> tuple[bool, list[str]]:
    env = os.environ if env is None else env
    lines, all_ok = [], True
    for role, var in LOGIN_SECRETS.items():
        ok, why = check_login(role, env.get(var))
        all_ok &= ok
        lines.append(f"{var:24} {role:22} {'OK' if ok else 'FAIL: ' + why}")
    lines.append("all 3 logins work" if all_ok else "NOT ready: fix the FAIL lines before switching the update on")
    return all_ok, lines


def _first(cur: psycopg.Cursor) -> str:
    row = cur.fetchone()
    return row[0] if isinstance(row, tuple) else next(iter(row.values()))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.roles", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["setup", "check"])
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"), help="the OWNER's database URL")
    args = ap.parse_args(argv)
    if args.command == "check":
        ok, lines = check()
        print("\n".join(lines))
        return 0 if ok else 1
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2
    with psycopg.connect(args.dsn) as conn:
        for line in setup(conn):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
