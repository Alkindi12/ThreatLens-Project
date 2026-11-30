"""Encrypted database backups (issue #15).

    python -m threatlens.backup dump --kind auto --out out/       # full on Sundays (UTC), else state
    python -m threatlens.backup restore --dsn <EMPTY database> FULL.dump.gpg [STATE.dump.gpg]
    python -m threatlens.backup prune --keep-full 4 --keep-state 7 < names.txt   # prints what to delete

Two kinds (design decision 2026-11-18; Neon Free allows 5 GB of data out a month):
  full    every table, weekly (~150 MB out after retention, ~0.6 GB a month)
  state   only what exists nowhere else: source watermarks and cursors, run history,
          retired ids and the retention log; nightly, a few hundred KB.
Every item is also in the published month files, which are the second copy.

Security:
  - pg_dump streams straight into gpg (AES-256, passphrase from THREATLENS_BACKUP_PASSPHRASE,
    handed over a private pipe): no unencrypted dump ever touches the disk. No passphrase
    or a short one: nothing is written.
  - The database password goes to pg_dump/pg_restore in the environment, never on the
    command line (other processes can read command lines).
  - Dumps hold no logins or passwords (roles are not part of a database dump) and no
    owners or grants; after a restore, run `python -m threatlens.roles setup`.
  - Each file has a plain `.json` sidecar: kind, date, SHA-256, row counts, migrations.
    Restore checks the checksum before decrypting and the row counts afterwards.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess  # nosec B404 # fixed argument lists, never a shell
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from .backup_names import NAME_RE, prune  # noqa: F401  (prune rule: standard library only)
from .redact import redact

FORMAT = 1
PASSPHRASE_ENV = "THREATLENS_BACKUP_PASSPHRASE"  # nosec B105 # the variable NAME, not a value
MIN_PASSPHRASE = 20
FULL_TABLES = ("items", "source_state", "runs", "retired_items", "retention_log", "schema_migrations")
STATE_TABLES = ("source_state", "runs", "retired_items", "retention_log")
STATE_SEQUENCES = ("runs_id_seq", "retention_log_id_seq")


class BackupError(Exception):
    pass


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _passphrase() -> bytes:
    p = os.environ.get(PASSPHRASE_ENV, "")
    if len(p) < MIN_PASSPHRASE:
        raise BackupError(f"{PASSPHRASE_ENV} is missing or shorter than {MIN_PASSPHRASE} characters; nothing written")
    return p.encode()


def _pg_env(dsn: str) -> tuple[str, dict[str, str]]:
    """(dsn without password, environment with PGPASSWORD)."""
    params = conninfo_to_dict(dsn)
    env = dict(os.environ)
    password = params.pop("password", None)
    if password:
        env["PGPASSWORD"] = str(password)
    return make_conninfo(**{k: str(v) for k, v in params.items() if v is not None}), env


def _gpg(args: list[str], passphrase: bytes, *, stdin: Any = None, stdout: Any = None,
         home: str) -> subprocess.Popen:
    r, w = os.pipe()
    proc = subprocess.Popen(  # nosec B603 B607
        ["gpg", "--homedir", home, "--batch", "--yes", "--quiet", "--no-tty", "--pinentry-mode", "loopback",
         "--passphrase-fd", str(r), *args],
        stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, pass_fds=(r,),
    )
    os.close(r)
    with os.fdopen(w, "wb") as f:
        f.write(passphrase)
    return proc


def _major(version_text: str) -> int:
    m = re.search(r"(\d+)(?:\.\d+)?", version_text)
    if not m:
        raise BackupError(f"cannot read a version from {version_text!r}")
    return int(m.group(1))


def _check_client(tool: str, conn: psycopg.Connection) -> str:
    out = subprocess.run([tool, "--version"], capture_output=True, text=True, check=True).stdout.strip()  # nosec B603 B607
    server = conn.info.server_version // 10000
    if _major(out) < server:
        raise BackupError(f"{tool} is version {_major(out)} but the server is {server}: install {tool} {server} or newer")
    return out


def _counts(conn: psycopg.Connection, tables: Iterable[str]) -> dict[str, int]:
    out = {}
    with conn.cursor() as cur:
        for t in tables:
            cur.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(t)))
            row = cur.fetchone()
            out[t] = int(row[0] if isinstance(row, tuple) else next(iter(row.values())))
    conn.commit()
    return out


def _migrations(conn: psycopg.Connection) -> list[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT name FROM schema_migrations ORDER BY name")
        rows = cur.fetchall()
    conn.commit()
    return [r[0] if isinstance(r, tuple) else r["name"] for r in rows]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def kind_for(now: datetime, requested: str) -> str:
    if requested != "auto":
        return requested
    return "full" if now.weekday() == 6 else "state"   # Sunday, UTC


def file_name(kind: str, now: datetime) -> str:
    return f"threatlens-{kind}-{now.strftime('%Y-%m-%d')}.dump.gpg"


# ---------------------------------------------------------------------------
# dump
# ---------------------------------------------------------------------------

def dump(dsn: str, out_dir: Path, kind: str, *, now: datetime | None = None) -> dict[str, Any]:
    """Write <name>.dump.gpg and <name>.dump.gpg.json into out_dir; return the sidecar."""
    if kind not in ("full", "state"):
        raise BackupError(f"unknown kind {kind!r}")
    now = now or datetime.now(timezone.utc)
    passphrase = _passphrase()
    with psycopg.connect(dsn) as conn:
        pg_dump_version = _check_client("pg_dump", conn)
        server_version = conn.info.server_version
        migrations = _migrations(conn)
        # counts first: a restore must hold at least these rows (writes between count and dump only add)
        counts = _counts(conn, FULL_TABLES if kind == "full" else STATE_TABLES)

    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / file_name(kind, now)
    args = ["pg_dump", "--format=custom", "--no-owner", "--no-privileges", "--compress=6"]
    if kind == "state":
        args.append("--data-only")
        for t in (*STATE_TABLES, *STATE_SEQUENCES):
            args += ["--table", t]
    plain_dsn, env = _pg_env(dsn)
    args.append(f"--dbname={plain_dsn}")

    with tempfile.TemporaryDirectory(prefix="tl-gpg-") as home:
        os.chmod(home, 0o700)
        dumper = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)  # nosec B603
        enc = _gpg(["--symmetric", "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512",
                    "--s2k-count", "65011712", "--output", str(target)],
                   passphrase, stdin=dumper.stdout, home=home)
        dumper.stdout.close()
        _, enc_err = enc.communicate()
        dump_err = dumper.stderr.read()
        dumper.wait()
    if dumper.returncode != 0 or enc.returncode != 0:
        target.unlink(missing_ok=True)
        raise BackupError(f"backup failed: pg_dump exit {dumper.returncode}, gpg exit {enc.returncode}: "
                          f"{redact((dump_err or enc_err).decode(errors='replace'))[:500]}")
    os.chmod(target, 0o600)
    sidecar = {
        "format": FORMAT, "kind": kind, "created": now.isoformat().replace("+00:00", "Z"),
        "file": target.name, "bytes": target.stat().st_size, "sha256": _sha256(target),
        "counts": counts, "migrations": migrations, "server_version": server_version,
        "pg_dump": pg_dump_version, "cipher": "gpg symmetric AES256",
    }
    Path(f"{target}.json").write_text(json.dumps(sidecar, indent=2) + "\n")
    return sidecar


# ---------------------------------------------------------------------------
# restore
# ---------------------------------------------------------------------------

def _read_sidecar(path: Path) -> dict[str, Any]:
    side = Path(f"{path}.json")
    try:
        doc = json.loads(side.read_bytes())
    except (OSError, ValueError) as e:
        raise BackupError(f"{side.name}: missing or unreadable ({e})") from e
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or doc.get("kind") not in ("full", "state"):
        raise BackupError(f"{side.name}: not a ThreatLens backup description")
    if _sha256(path) != doc.get("sha256"):
        raise BackupError(f"{path.name}: checksum does not match its .json: damaged or replaced, not restored")
    return doc


def _restore_one(path: Path, dsn: str, passphrase: bytes, extra: list[str]) -> None:
    """Decrypt to a private temporary file, then restore it in one transaction.

    gpg checks a file's integrity (MDC) only at its END, so streaming its output straight into
    pg_restore wrote everything before a tampered file was noticed: a "failed" restore left the
    possibly altered data in the target (pentest TL-2026-07). Now nothing reaches the database
    until gpg has verified the whole file, and a pg_restore error rolls back everything."""
    plain_dsn, env = _pg_env(dsn)
    with tempfile.TemporaryDirectory(prefix="tl-gpg-") as home, \
            tempfile.TemporaryDirectory(prefix="tl-restore-", dir=os.environ.get("THREATLENS_TMP")) as work:
        os.chmod(home, 0o700)
        os.chmod(work, 0o700)
        plain = Path(work) / "restore.dump"
        with open(os.open(plain, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            dec = _gpg(["--decrypt", str(path)], passphrase, stdout=out, home=home)
            dec.communicate()
        if dec.returncode != 0:
            raise BackupError(f"{path.name}: could not decrypt (wrong passphrase or damaged file); nothing restored")
        restorer = subprocess.run(  # nosec B603 B607
            ["pg_restore", "--no-owner", "--no-acl", "--exit-on-error", "--single-transaction", *extra,
             f"--dbname={plain_dsn}", str(plain)],
            capture_output=True, env=env, check=False)
    if restorer.returncode != 0:
        raise BackupError(f"{path.name}: pg_restore failed, nothing restored: "
                          f"{redact(restorer.stderr.decode(errors='replace'))[:500]}")


def restore(dsn: str, files: list[Path], *, force: bool = False) -> dict[str, Any]:
    """Restore a full backup (and optionally a newer state backup) into an EMPTY database."""
    passphrase = _passphrase()
    docs = [(p, _read_sidecar(p)) for p in files]
    kinds = [d["kind"] for _, d in docs]
    if kinds not in (["full"], ["full", "state"], ["state"]):
        raise BackupError("give one full backup, optionally followed by one state backup (or a state backup alone "
                          "for a database that already has the schema)")
    with psycopg.connect(dsn) as conn:
        _check_client("pg_restore", conn)
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('public.items') IS NOT NULL")
            has_items = cur.fetchone()[0]
        conn.commit()
    restored: dict[str, int] = {}
    expected: dict[str, int] = {}
    for path, doc in docs:
        if doc["kind"] == "full":
            if has_items and not force:
                raise BackupError("the target database already has ThreatLens tables; restore into an empty one")
            _restore_one(path, dsn, passphrase, [])
        else:
            with psycopg.connect(dsn) as conn:
                if _migrations(conn) != doc["migrations"]:
                    raise BackupError(f"{path.name}: made with migrations {doc['migrations']}, the target has "
                                      f"{_migrations(conn)}; run `python -m threatlens.migrate` (or restore the "
                                      "matching full backup) first")
                with conn.cursor() as cur:
                    cur.execute(sql.SQL("TRUNCATE {}").format(sql.SQL(", ").join(map(sql.Identifier, STATE_TABLES))))
                conn.commit()
            _restore_one(path, dsn, passphrase, ["--data-only"])
        expected.update(doc["counts"])
    with psycopg.connect(dsn) as conn:
        restored = _counts(conn, expected)
    short = {t: (restored[t], n) for t, n in expected.items() if restored[t] < n}
    if short:
        raise BackupError(f"restored fewer rows than the backup counted: {short}")
    return {"restored": [p.name for p in files], "counts": restored}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.backup", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dump")
    d.add_argument("--kind", choices=["auto", "full", "state"], default="auto")
    d.add_argument("--out", type=Path, required=True)
    d.add_argument("--dsn", default=os.environ.get("DATABASE_URL"))
    r = sub.add_parser("restore")
    r.add_argument("files", type=Path, nargs="+")
    r.add_argument("--dsn", required=True, help="an EMPTY database (or one with the schema, for a state backup)")
    r.add_argument("--force", action="store_true", help="restore a full backup even if tables exist")
    p = sub.add_parser("prune")
    p.add_argument("--keep-full", type=int, default=4)
    p.add_argument("--keep-state", type=int, default=7)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "dump":
            if not args.dsn:
                print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
                return 2
            now = datetime.now(timezone.utc)
            side = dump(args.dsn, args.out, kind_for(now, args.kind), now=now)
            print(json.dumps({k: side[k] for k in ("kind", "file", "bytes", "counts")}))
        elif args.cmd == "restore":
            print(json.dumps(restore(args.dsn, args.files, force=args.force)))
        else:
            for name in prune(sys.stdin, keep_full=args.keep_full, keep_state=args.keep_state):
                print(name)
    except BackupError as e:
        print(f"backup: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
