"""Backups (issue #15): encrypted round trip, nothing in clear, wrong passphrase, tampering,
safe restore target, state-on-top-of-full, migration mismatch, pruning, kind choice."""
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest

from threatlens import backup, db, retention
from threatlens.backup import BackupError, dump, file_name, kind_for, prune, restore
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.migrate import apply_migrations
from threatlens.publish import export

NOW = datetime(2026, 11, 22, 3, 0, tzinfo=timezone.utc)      # a Sunday
PASS = "test-only-passphrase-not-real-0123"  # pragma: allowlist secret
TOOLS = all(shutil.which(t) for t in ("pg_dump", "pg_restore", "gpg"))
needs_tools = pytest.mark.skipif(not TOOLS and not os.environ.get("THREATLENS_REQUIRE_BACKUP_TOOLS"),
                                 reason="pg_dump, pg_restore or gpg not installed")


def cve(n: int, published: datetime) -> Item:
    c = f"CVE-2026-{n:05d}"
    return Item(id=item_id(cve=c), type=ItemType.VULNERABILITY, title=f"{c} title", summary="<script>x</script>",
                identifiers=[c], published_at=published,
                sources=[SourceRef(source="cve_program", url=f"https://www.cve.org/CVERecord?id={c}", fetched_at=published)])


def other_db(dsn: str, name: str) -> str:
    p = urlsplit(dsn)
    return urlunsplit((p.scheme, p.netloc, f"/{name}", p.query, ""))


@pytest.fixture
def passphrase(monkeypatch):
    monkeypatch.setenv(backup.PASSPHRASE_ENV, PASS)


@pytest.fixture
def target(dsn):
    """An empty scratch database on the same server, dropped afterwards."""
    name = "threatlens_restore_test"
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name}")
        c.execute(f"CREATE DATABASE {name}")
    yield other_db(dsn, name)
    with psycopg.connect(dsn, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture
def filled(conn, tmp_path):
    db.upsert_items(conn, [cve(n, NOW - timedelta(days=200 if n < 3 else 5)) for n in range(1, 6)], now=NOW - timedelta(days=150))
    db.ensure_source(conn, "nvd")
    db.record_success(conn, "nvd", NOW - timedelta(hours=1), at=NOW - timedelta(hours=1), cursor={"x": 1})
    run_id = db.start_run(conn)
    db.finish_run(conn, run_id, result="ok", sources_run=["nvd"], added=5, updated=0)
    export(conn, tmp_path / "site", now=NOW - timedelta(days=149))
    assert retention.run(conn, tmp_path / "site" / "manifest.json", now=NOW).deleted == 2
    return conn


def rows(dsn, query):
    with psycopg.connect(dsn) as c:
        return c.execute(query).fetchall()


@needs_tools
def test_full_round_trip_and_nothing_in_clear(dsn, filled, passphrase, target, tmp_path):
    side = dump(dsn, tmp_path / "out", "full", now=NOW)
    files = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert files == ["threatlens-full-2026-11-22.dump.gpg", "threatlens-full-2026-11-22.dump.gpg.json"]
    data = (tmp_path / "out" / side["file"]).read_bytes()
    assert not data.startswith(b"PGDMP") and b"CVE-2026-00003" not in data and b"cve_program" not in data
    assert oct((tmp_path / "out" / side["file"]).stat().st_mode & 0o777) == "0o600"
    assert side["counts"] == {"items": 3, "source_state": 1, "runs": 1, "retired_items": 2, "retention_log": 1,
                              "schema_migrations": len(side["migrations"])}

    result = restore(target, [tmp_path / "out" / side["file"]])
    assert result["counts"] == side["counts"]
    assert rows(target, "SELECT id, summary FROM items ORDER BY id") == rows(dsn, "SELECT id, summary FROM items ORDER BY id")
    assert rows(target, "SELECT cursor FROM source_state") == [({"x": 1},)]
    apply_migrations(target)          # nothing left to apply: the migration list came along
    assert rows(target, "SELECT count(*) FROM schema_migrations") == [(len(side["migrations"]),)]


@needs_tools
def test_state_on_top_of_full(dsn, filled, passphrase, target, tmp_path):
    full = dump(dsn, tmp_path / "out", "full", now=NOW)
    # a day later: new run and watermark; items are not part of the state backup
    db.record_success(filled, "nvd", NOW + timedelta(days=1), at=NOW + timedelta(days=1), cursor={"x": 2})
    db.finish_run(filled, db.start_run(filled), result="ok", sources_run=["nvd"], added=0, updated=0)
    state = dump(dsn, tmp_path / "out", "state", now=NOW + timedelta(days=1))
    assert set(state["counts"]) == set(backup.STATE_TABLES) and state["counts"]["runs"] == 2

    restore(target, [tmp_path / "out" / full["file"], tmp_path / "out" / state["file"]])
    assert rows(target, "SELECT cursor FROM source_state") == [({"x": 2},)]
    assert rows(target, "SELECT count(*) FROM runs") == [(2,)]
    assert rows(target, "SELECT count(*) FROM items") == [(3,)]
    with psycopg.connect(target) as c:           # counters continue after the restored rows
        assert c.execute("INSERT INTO runs DEFAULT VALUES RETURNING id").fetchone()[0] > 2


@needs_tools
def test_wrong_passphrase_restores_nothing(dsn, filled, passphrase, target, tmp_path, monkeypatch):
    side = dump(dsn, tmp_path / "out", "full", now=NOW)
    monkeypatch.setenv(backup.PASSPHRASE_ENV, "a-different-passphrase-0000")
    with pytest.raises(BackupError, match="could not decrypt"):
        restore(target, [tmp_path / "out" / side["file"]])
    assert rows(target, "SELECT to_regclass('public.items')") == [(None,)]


@needs_tools
def test_tampered_file_is_refused_before_decrypting(dsn, filled, passphrase, target, tmp_path):
    side = dump(dsn, tmp_path / "out", "full", now=NOW)
    path = tmp_path / "out" / side["file"]
    data = bytearray(path.read_bytes())
    data[-10] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(BackupError, match="checksum"):
        restore(target, [path])


@needs_tools
def test_refuses_a_target_that_already_has_tables(dsn, filled, passphrase, tmp_path):
    side = dump(dsn, tmp_path / "out", "full", now=NOW)
    with pytest.raises(BackupError, match="empty one"):
        restore(dsn, [tmp_path / "out" / side["file"]])
    assert rows(dsn, "SELECT count(*) FROM items") == [(3,)]


@needs_tools
def test_state_needs_the_same_migrations(dsn, filled, passphrase, target, tmp_path):
    state = dump(dsn, tmp_path / "out", "state", now=NOW)
    apply_migrations(target)
    with psycopg.connect(target) as c:
        c.execute("DELETE FROM schema_migrations WHERE name = (SELECT max(name) FROM schema_migrations)")
    with pytest.raises(BackupError, match="migrations"):
        restore(target, [tmp_path / "out" / state["file"]])


@pytest.mark.parametrize("value", [None, "", "short"])
def test_no_or_weak_passphrase_writes_nothing(dsn, conn, tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(backup.PASSPHRASE_ENV, raising=False)
    else:
        monkeypatch.setenv(backup.PASSPHRASE_ENV, value)
    with pytest.raises(BackupError, match="passphrase|PASSPHRASE"):
        dump(dsn, tmp_path / "out", "full", now=NOW)
    assert not (tmp_path / "out").exists()


def test_password_never_on_the_command_line():
    plain, env = backup._pg_env("postgresql://u:s3cret-value@db.example:5432/x?sslmode=require")  # pragma: allowlist secret
    assert "s3cret" not in plain and env["PGPASSWORD"] == "s3cret-value"  # pragma: allowlist secret
    assert "sslmode=require" in plain and "db.example" in plain


def test_order_of_files_is_checked(tmp_path, passphrase):
    for kind in ("state", "full"):
        p = tmp_path / f"{kind}.dump.gpg"
        p.write_bytes(b"x")
        (tmp_path / f"{kind}.dump.gpg.json").write_text(
            '{"format": 1, "kind": "%s", "sha256": "%s", "counts": {}, "migrations": []}'
            % (kind, backup._sha256(p)))
    with pytest.raises(BackupError, match="one full backup"):
        restore("postgresql://unused/x", [tmp_path / "state.dump.gpg", tmp_path / "full.dump.gpg"])


@pytest.mark.parametrize("sidecar", [None, "not json", '{"format": 2, "kind": "full"}', '{"format": 1, "kind": "evil"}'])
def test_bad_sidecar_is_refused(tmp_path, passphrase, sidecar):
    p = tmp_path / "x.dump.gpg"
    p.write_bytes(b"x")
    if sidecar is not None:
        (tmp_path / "x.dump.gpg.json").write_text(sidecar)
    with pytest.raises(BackupError):
        restore("postgresql://unused/x", [p])


def test_kind_and_names():
    assert kind_for(NOW, "auto") == "full"                         # Sunday
    assert kind_for(NOW + timedelta(days=1), "auto") == "state"
    assert kind_for(NOW + timedelta(days=1), "full") == "full"
    assert file_name("state", NOW) == "threatlens-state-2026-11-22.dump.gpg"


def test_prune_keeps_the_newest_and_ignores_other_files():
    names = []
    for d in range(10):
        day = (NOW - timedelta(days=d)).strftime("%Y-%m-%d")
        names += [f"threatlens-state-{day}.dump.gpg", f"threatlens-state-{day}.dump.gpg.json"]
    for w in range(6):
        day = (NOW - timedelta(weeks=w)).strftime("%Y-%m-%d")
        names += [f"threatlens-full-{day}.dump.gpg", f"threatlens-full-{day}.dump.gpg.json"]
    names += ["site-data.tar.gz", "threatlens-full-evil.dump.gpg", "../threatlens-state-2026-01-01.dump.gpg"]
    gone = prune(names, keep_full=4, keep_state=7)
    assert sorted(gone) == sorted([
        "threatlens-state-2026-11-15.dump.gpg", "threatlens-state-2026-11-15.dump.gpg.json",
        "threatlens-state-2026-11-13.dump.gpg", "threatlens-state-2026-11-13.dump.gpg.json",
        "threatlens-state-2026-11-14.dump.gpg", "threatlens-state-2026-11-14.dump.gpg.json",
        "threatlens-full-2026-10-25.dump.gpg", "threatlens-full-2026-10-25.dump.gpg.json",
        "threatlens-full-2026-10-18.dump.gpg", "threatlens-full-2026-10-18.dump.gpg.json",
    ])
    assert prune(names[:2], keep_full=0, keep_state=0) == [], "always keeps at least the newest"


def test_client_older_than_server_is_refused(conn, monkeypatch):
    def fake_run(args, **kw):
        return subprocess.CompletedProcess(args, 0, stdout="pg_dump (PostgreSQL) 9.6.0\n")
    monkeypatch.setattr(backup.subprocess, "run", fake_run)
    with pytest.raises(BackupError, match="install pg_dump"):
        backup._check_client("pg_dump", conn)


def test_cli_prune(tmp_path, monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("threatlens-state-2026-11-01.dump.gpg\nthreatlens-state-2026-11-02.dump.gpg\n"))
    assert backup.main(["prune", "--keep-state", "1"]) == 0
    assert capsys.readouterr().out.strip() == "threatlens-state-2026-11-01.dump.gpg"


def test_module_has_no_shell(tmp_path):
    src = Path(backup.__file__).read_text()
    assert "shell=True" not in src and "os.system" not in src


def test_prune_rule_needs_only_the_standard_library():
    """The backup upload job runs it with the slim runner's own python3, nothing installed (#44)."""
    import ast
    import sys as _sys

    from threatlens import backup_names
    tree = ast.parse(Path(backup_names.__file__).read_text())
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert mods <= set(_sys.stdlib_module_names) | {"__future__"}, mods
    out = subprocess.run([_sys.executable, "-m", "threatlens.backup_names", "--keep-state", "1"],
                         input="threatlens-state-2026-11-01.dump.gpg\nthreatlens-state-2026-11-02.dump.gpg\n",
                         capture_output=True, text=True, cwd=Path(backup_names.__file__).parent.parent, check=True)
    assert out.stdout.strip() == "threatlens-state-2026-11-01.dump.gpg"


@needs_tools
def test_a_file_that_fails_gpgs_integrity_check_restores_nothing(dsn, filled, passphrase, target, tmp_path):
    """Pentest TL-2026-07: gpg checks integrity only at the end; streaming its output into pg_restore wrote
    all the data before the failure. Simulates someone who can replace both the file and its .json."""
    import hashlib
    import json
    side = dump(dsn, tmp_path / "out", "full", now=NOW)
    path = tmp_path / "out" / side["file"]
    data = bytearray(path.read_bytes())
    data[int(len(data) * 0.97)] ^= 0x01
    path.write_bytes(bytes(data))
    sidecar = path.with_name(path.name + ".json")
    doc = json.loads(sidecar.read_text())
    doc["sha256"] = hashlib.sha256(bytes(data)).hexdigest()
    sidecar.write_text(json.dumps(doc))
    with pytest.raises(BackupError, match="could not decrypt"):
        restore(target, [path])
    assert rows(target, "SELECT to_regclass('public.items')") == [(None,)], "nothing reached the database"
