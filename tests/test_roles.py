"""Least-privilege logins: the collector writes items but cannot delete or change the schema; the reader only reads;
retention only removes archived items."""
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from threatlens import db
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.publish import export
from threatlens.roles import COLLECTOR, READER, RETENTION, setup

TEST_ONLY = "test-only-not-a-real-login"  # set on the throwaway test database only
T0 = datetime(2026, 11, 17, tzinfo=timezone.utc)


def as_role(dsn: str, role: str) -> str:
    parts = urlsplit(dsn)
    host = parts.hostname + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, f"{role}:{TEST_ONLY}@{host}", parts.path, parts.query, ""))


@pytest.fixture
def roles(conn, dsn):
    first = setup(conn)
    again = setup(conn)
    assert "grants applied on items, source_state, runs, explanations, retired_items, retention_log" in again and not any(x.startswith("created") for x in again)
    with conn.cursor() as cur:
        for role in (COLLECTOR, READER, RETENTION):
            cur.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(TEST_ONLY)))
    conn.commit()
    return first


def item(n: int) -> Item:
    c = f"CVE-2026-{n:05d}"
    return Item(id=item_id(cve=c), type=ItemType.VULNERABILITY, title=c, identifiers=[c], published_at=T0,
                sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=T0)])


def refused(conn, statement: str) -> bool:
    try:
        with conn.cursor() as cur:
            cur.execute(statement)
        conn.commit()
        return False
    except psycopg.errors.InsufficientPrivilege:
        conn.rollback()
        return True


def test_collector_writes_but_cannot_delete_or_change_the_schema(roles, dsn):
    with psycopg.connect(as_role(dsn, COLLECTOR), row_factory=dict_row) as c:
        assert db.upsert_items(c, [item(1)], now=T0).added == 1
        db.ensure_source(c, "nvd")
        db.record_success(c, "nvd", T0, at=T0)
        run_id = db.start_run(c)
        db.finish_run(c, run_id, result="ok", sources_run=["nvd"], added=1, updated=0)
        assert refused(c, "DELETE FROM items")
        assert refused(c, "TRUNCATE items")
        assert refused(c, "DROP TABLE items")
        assert refused(c, "CREATE TABLE evil (x int)")
        assert refused(c, "ALTER TABLE items ADD COLUMN evil int")


def test_reader_only_reads(roles, dsn, conn, tmp_path):
    db.upsert_items(conn, [item(2)], now=T0)
    with psycopg.connect(as_role(dsn, READER), row_factory=dict_row) as r:
        assert export(r, tmp_path / "data", now=T0)["changed_items"] == 1
        from threatlens.publish import write_status
        from threatlens.report import build
        write_status(r, tmp_path / "data", {"mode": "full"}, now=T0)     # includes the metrics block
        assert build(r, days=7, now=T0, g1=True).totals["items"] == 1
        assert refused(r, "UPDATE items SET title = 'x'")
        assert refused(r, "INSERT INTO runs DEFAULT VALUES")
        assert refused(r, "DELETE FROM items")
        assert refused(r, "CREATE TABLE evil (x int)")


def test_retention_removes_archived_items_and_nothing_else(roles, dsn, conn, tmp_path):
    from datetime import timedelta

    from threatlens import retention

    old = T0 - timedelta(days=200)
    db.upsert_items(conn, [Item(id=item_id(cve="CVE-2025-00001"), type=ItemType.VULNERABILITY, title="old",
                                identifiers=["CVE-2025-00001"], published_at=old,
                                sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=old)])],
                    now=old)
    export(conn, tmp_path / "data", now=old + timedelta(days=1))
    with psycopg.connect(as_role(dsn, COLLECTOR)) as c:      # Stage 4: the collector login writes explanations
        c.execute("INSERT INTO explanations (item_id, model, prompt_version, source_hash, body) "
                  "VALUES (%s, 'm', 1, 'h', '{}')", (item_id(cve="CVE-2025-00001"),))
    with psycopg.connect(as_role(dsn, RETENTION), row_factory=dict_row) as r:
        report = retention.run(r, tmp_path / "data" / "manifest.json", now=T0)
        assert report.status == "done" and report.deleted == 1
        assert refused(r, "DELETE FROM explanations")             # only through the item's cascade
        assert refused(r, "UPDATE items SET title = 'x'")
        assert refused(r, "INSERT INTO runs DEFAULT VALUES")
        assert refused(r, "DELETE FROM runs")
        assert refused(r, "DELETE FROM retired_items")
        assert refused(r, "TRUNCATE items")
        assert refused(r, "CREATE TABLE evil (x int)")
    with psycopg.connect(as_role(dsn, COLLECTOR), row_factory=dict_row) as c:
        assert refused(c, "DELETE FROM retired_items")
        assert refused(c, "INSERT INTO retired_items VALUES ('x')")


def test_migration_007_grants_when_the_logins_already_exist(roles, dsn, conn):
    """The hourly run applies migrations on its own; the nightly pg_dump (reader) must still read
    every table without waiting for `roles setup`."""
    from pathlib import Path

    with psycopg.connect(dsn, autocommit=True) as o:
        o.execute("REVOKE ALL ON explanations FROM threatlens_reader, threatlens_collector")
        o.execute((Path(__file__).resolve().parent.parent / "sql" / "007_explanations.sql")
                  .read_text().split("-- Grants here too", 1)[1].split("\n", 4)[4])
    with psycopg.connect(as_role(dsn, READER)) as r:
        r.execute("SELECT count(*) FROM explanations")
    with psycopg.connect(as_role(dsn, COLLECTOR)) as c:
        assert refused(c, "DELETE FROM explanations")


def test_reader_can_make_a_backup(roles, dsn, conn, tmp_path, monkeypatch):
    import shutil

    from threatlens import backup

    if not all(shutil.which(t) for t in ("pg_dump", "gpg")):
        pytest.skip("pg_dump or gpg not installed")
    db.upsert_items(conn, [item(3)], now=T0)
    monkeypatch.setenv(backup.PASSPHRASE_ENV, "test-only-passphrase-not-real-0123")  # pragma: allowlist secret
    for kind in ("full", "state"):
        side = backup.dump(as_role(dsn, READER), tmp_path / "out", kind, now=T0)
        assert side["kind"] == kind and side["bytes"] > 0


# --- `roles check`: the read-only login test run before the hourly update is switched on (#18) ---

from threatlens import roles as roles_mod  # noqa: E402


def login_env(dsn: str) -> dict[str, str]:
    return {var: as_role(dsn, role) for role, var in roles_mod.LOGIN_SECRETS.items()}


def test_check_passes_when_all_three_logins_work(roles, dsn):
    ok, lines = roles_mod.check(login_env(dsn))
    assert ok and lines[-1] == "all 3 logins work"
    assert all(line.endswith(" OK") for line in lines[:3])
    assert TEST_ONLY not in "\n".join(lines)


def test_check_names_each_mistake_without_echoing_the_value(roles, dsn):
    env = login_env(dsn)
    env["COLLECTOR_DATABASE_URL"] = f"ALTER ROLE threatlens_collector PASSWORD '{TEST_ONLY}';"
    env["READER_DATABASE_URL"] = dsn                      # the owner's address in the reader's place
    del env["RETENTION_DATABASE_URL"]
    ok, lines = roles_mod.check(env)
    text = "\n".join(lines)
    assert not ok and lines[-1].startswith("NOT ready")
    assert "COLLECTOR_DATABASE_URL" in lines[0] and "holds SQL text" in lines[0]
    assert "logs in as" in lines[1] and "expected threatlens_reader" in lines[1]
    assert lines[2].endswith("FAIL: not set")
    assert TEST_ONLY not in text and dsn not in text


@pytest.mark.parametrize("value, why", [
    ("", "not set"),
    ("ep-x.neon.tech", "not a database address"),
    ("postgresql://a:b@[bad/x", "cannot be read"),
])
def test_check_login_rejects_values_that_are_not_addresses(value, why):
    ok, msg = roles_mod.check_login(COLLECTOR, value)
    assert not ok and why in msg


def test_check_login_reports_a_missing_role(dsn):
    ok, msg = roles_mod.check_login("threatlens_nobody", as_role(dsn, "threatlens_nobody"))
    assert not ok and "does not exist" in msg   # trust: says so; password auth: "wrong password, or …"


def test_check_login_reports_missing_grants(conn, dsn):
    role = "threatlens_nogrants"
    with conn.cursor() as cur:
        cur.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
        cur.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(TEST_ONLY)))
    conn.commit()
    try:
        ok, msg = roles_mod.check_login(role, as_role(dsn, role))
        assert not ok and "cannot read items" in msg
    finally:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
        conn.commit()


def test_check_login_turns_neon_errors_into_one_plain_line(monkeypatch):
    neon = ('connection is bad: connection to server at "2a05::1", port 5432 failed: Network is unreachable\n'
            'Multiple connection attempts failed. All failures were:\n'
            "- host: 'ep-x.neon.tech' connection failed: FATAL:  password authentication failed for user 'threatlens_collector'")
    def refuse(*a, **k):
        raise psycopg.OperationalError(neon)
    monkeypatch.setattr(roles_mod.psycopg, "connect", refuse)
    dsn = f"postgresql://threatlens_collector:{TEST_ONLY}@ep-x.neon.tech/threatlens"
    assert roles_mod.check_login(COLLECTOR, dsn) == (False, "wrong password, or that login does not exist (the database refused it)")

    def timeout(*a, **k):
        raise psycopg.OperationalError(f'connection to server at "2a05::1" failed: Network is unreachable\n'
                                       f"timeout expired for {dsn}")
    monkeypatch.setattr(roles_mod.psycopg, "connect", timeout)
    ok, msg = roles_mod.check_login(COLLECTOR, dsn)
    assert not ok and msg.startswith("timeout expired") and TEST_ONLY not in msg


def test_check_command_exit_codes(roles, dsn, monkeypatch, capsys):
    for var, value in login_env(dsn).items():
        monkeypatch.setenv(var, value)
    assert roles_mod.main(["check"]) == 0
    monkeypatch.delenv("READER_DATABASE_URL")
    assert roles_mod.main(["check"]) == 1
    out = capsys.readouterr().out
    assert "FAIL: not set" in out and TEST_ONLY not in out


def test_retention_login_cannot_delete_an_exploited_item(roles, dsn, conn):
    """Pentest TL-2026-06: the rule held only in retention.py; now the database enforces it too."""
    exploited = item(90001).model_copy(update={"exploited": True, "type": ItemType.EXPLOITED_VULNERABILITY})
    db.upsert_items(conn, [exploited, item(90002)], now=T0)
    conn.commit()
    with psycopg.connect(as_role(dsn, RETENTION), row_factory=dict_row) as r:
        assert refused(r, "DELETE FROM items WHERE id = 'cve:CVE-2026-90001'"), "an exploited item never goes"
        assert refused(r, "DELETE FROM items"), "a delete that includes an exploited item fails as a whole"
        with r.cursor() as cur:
            cur.execute("DELETE FROM items WHERE id = 'cve:CVE-2026-90002'")
            assert cur.rowcount == 1, "non-exploited items can still be removed"
        r.rollback()
        assert refused(r, "ALTER TABLE items DISABLE TRIGGER items_keep_exploited")
        assert refused(r, "DROP TRIGGER items_keep_exploited ON items")
