"""Command-line entry points and the download retry path (step 20, #16): every command
refuses to run without a database address, refuses bad input with exit code 2, and does
its job when given what it needs."""
import json
import shutil
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from threatlens import backup, db, http, migrate, publish, report, retention, run, site
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.tagging import __main__ as tagging_cli

NOW = datetime.now(timezone.utc)


def cve(n: int, published: datetime) -> Item:
    c = f"CVE-2026-{n:05d}"
    return Item(id=item_id(cve=c), type=ItemType.VULNERABILITY, title=f"{c} remote code execution in Ivanti",
                summary="SQL injection", identifiers=[c], published_at=published, vendors=["ivanti"],
                sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=published)])


@pytest.fixture
def no_dsn(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)


@pytest.mark.parametrize("main, argv", [
    (run.main, []), (publish.main, ["--dir", "x"]), (report.main, []), (retention.main, []),
    (backup.main, ["dump", "--out", "x"]), (migrate.main, []), (tagging_cli.main, ["stats"]),
])
def test_every_command_needs_a_database_address(no_dsn, main, argv, capsys):
    assert main(argv) == 2
    assert "DATABASE_URL" in capsys.readouterr().err


def test_run_list_and_unknown_source(no_dsn, capsys):
    assert run.main(["--list"]) == 0
    assert "cisa_kev" in capsys.readouterr().out
    assert run.main(["--source", "nope"]) == 2


def test_migrate_twice(dsn, capsys):
    assert migrate.main(["--dsn", dsn]) == 0
    assert "nothing (up to date)" in capsys.readouterr().out


def test_tagging_stats_and_retag(dsn, conn, capsys):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=1))], now=NOW)
    assert tagging_cli.main(["stats", "--dsn", dsn]) == 0
    assert tagging_cli.main(["retag", "--dsn", dsn]) == 0
    assert capsys.readouterr().out


def test_publish_and_retention_commands(dsn, conn, tmp_path, capsys):
    db.upsert_items(conn, [cve(1, NOW - timedelta(days=200))], now=NOW - timedelta(days=150))
    assert publish.main(["--dsn", dsn, "--dir", str(tmp_path / "data")]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "full"
    manifest = str(tmp_path / "data" / "manifest.json")
    assert retention.main(["--dsn", dsn, "--manifest", manifest, "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["would_delete"] == 1
    assert retention.main(["--dsn", dsn, "--manifest", manifest]) == 0
    assert json.loads(capsys.readouterr().out)["deleted"] == 1
    assert retention.main(["--dsn", dsn, "--vacuum-full"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "vacuum-full" and out["db_bytes_after"] > 0


@pytest.mark.skipif(not all(shutil.which(t) for t in ("pg_dump", "gpg")), reason="pg_dump or gpg not installed")
def test_backup_commands(dsn, conn, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(backup.PASSPHRASE_ENV, "test-only-passphrase-not-real-0123")  # pragma: allowlist secret
    assert backup.main(["dump", "--kind", "state", "--out", str(tmp_path), "--dsn", dsn]) == 0
    assert json.loads(capsys.readouterr().out)["kind"] == "state"
    (tmp_path / "bad.dump.gpg").write_bytes(b"x")
    assert backup.main(["restore", "--dsn", dsn, str(tmp_path / "bad.dump.gpg")]) == 1
    assert "missing or unreadable" in capsys.readouterr().err


def test_viewer_refuses_and_serves(tmp_path, monkeypatch, capsys):
    data = tmp_path / "data"
    assert site.main(["serve", "--data", str(data)]) == 2, "no feed files yet"
    assert "no feed files" in capsys.readouterr().err
    data.mkdir()
    (data / "index.json").write_text('{"format": 1, "items": []}')
    for host in ("0.0.0.0", "192.168.1.5", "example.org"):
        assert site.main(["serve", "--data", str(data), "--host", host, "--port", "0"]) == 2
        assert "refusing to listen" in capsys.readouterr().err

    def stop(self):
        raise KeyboardInterrupt
    monkeypatch.setattr(site.ThreadingHTTPServer, "serve_forever", stop)
    assert site.main(["serve", "--data", str(data), "--port", "0"]) == 0
    assert "this machine only" in capsys.readouterr().out


def test_download_retries_network_errors_then_gives_up(tmp_path):
    calls = []

    def flaky(request):
        calls.append(1)
        if len(calls) < 2:
            raise httpx.ConnectError("connection reset")
        return httpx.Response(200, content=b"hello")
    slept: list[float] = []
    with httpx.Client(transport=httpx.MockTransport(flaky)) as c:
        assert http.download("https://example.org/f", tmp_path / "f", client=c, sleep=slept.append) == 5
    assert (tmp_path / "f").read_bytes() == b"hello" and len(slept) == 1

    def down(request):
        raise httpx.ConnectError("no route to host")
    with httpx.Client(transport=httpx.MockTransport(down)) as c:
        with pytest.raises(http.FetchError, match="ConnectError.*after 3 attempt"):
            http.download("https://example.org/f", tmp_path / "g", client=c, sleep=lambda s: None, attempts=3)


def test_download_without_a_client_closes_its_own(tmp_path, monkeypatch):
    closed = []

    class Tracking(httpx.Client):
        def close(self):
            closed.append(1)
            super().close()
    monkeypatch.setattr(http, "client", lambda **kw: Tracking(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"x"))))
    assert http.download("https://example.org/f", tmp_path / "f") == 1
    assert closed == [1]


def test_roles_command(dsn, no_dsn, capsys):
    from threatlens import roles
    assert roles.main(["setup"]) == 2
    assert roles.main(["setup", "--dsn", dsn]) == 0
    assert "grants applied" in capsys.readouterr().out
