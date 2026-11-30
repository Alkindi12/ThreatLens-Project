"""The collector base class and the runner: due-check, watermark, isolation, reports."""
from datetime import datetime, timedelta, timezone

import pytest

from threatlens import db, run as runner
from threatlens.collectors import REGISTRY, Collector, register
from threatlens.model import Item, ItemType, SourceRef, item_id

T0 = datetime(2026, 11, 17, 9, 0, tzinfo=timezone.utc)


def rec(n: int, title: str | None = None) -> dict:
    return {"cve": f"CVE-2026-{n:05d}", "title": title or f"Flaw number {n}"}


class Fake(Collector):
    """A collector fed from a list; records whose title is 'BAD' make convert raise, 'SKIP' returns None."""

    name = "fake"
    interval_minutes = 30
    initial_lookback = timedelta(days=365)
    records: list = []
    fail_fetch: Exception | None = None
    fetch_calls: list = []

    def fetch(self, since):
        type(self).fetch_calls.append(since)
        if self.fail_fetch:
            raise self.fail_fetch
        yield from self.records

    def convert(self, raw):
        if raw["title"] == "BAD":
            raise ValueError("unreadable record")
        if raw["title"] == "SKIP":
            return None
        return Item(
            id=item_id(cve=raw["cve"]), type=ItemType.VULNERABILITY, title=raw["title"],
            identifiers=[raw["cve"]], published_at=T0,
            sources=[SourceRef(source=self.name, url=f"https://fake.test/{raw['cve']}", fetched_at=T0)],
        )


def make(name="fake", **attrs) -> type[Fake]:
    """A fresh Fake subclass so class-level state never leaks between tests."""
    return type(name.title(), (Fake,), {"name": name, "records": [], "fetch_calls": [], "fail_fetch": None, **attrs})


def state(conn, name):
    return db.get_source_state(conn, name)


def count(conn):
    return conn.execute("SELECT count(*) AS n FROM items").fetchone()["n"]


# -- due-check and watermark -------------------------------------------------

def test_first_run_uses_lookback_and_sets_watermark(conn):
    C = make(records=[rec(1), rec(2)])
    r = C().run(conn, now=T0)
    assert r.status == "ok" and (r.fetched, r.added, r.updated, r.unchanged) == (2, 2, 0, 0)
    assert C.fetch_calls == [T0 - timedelta(days=365)]
    assert r.watermark == T0 - timedelta(minutes=10)
    s = state(conn, "fake")
    assert s["watermark"] == T0 - timedelta(minutes=10)
    assert s["last_run_at"] == s["last_success_at"] == T0
    assert s["consecutive_failures"] == 0 and s["last_error"] is None
    assert count(conn) == 2


def test_not_due_is_skipped_without_fetching(conn):
    C = make(records=[rec(1)])
    C().run(conn, now=T0)
    r = C().run(conn, now=T0 + timedelta(minutes=29))
    assert r.status == "skipped" and r.fetched == 0
    assert len(C.fetch_calls) == 1
    assert state(conn, "fake")["last_run_at"] == T0, "a skipped run leaves the state alone"


def test_force_runs_even_when_not_due(conn):
    C = make(records=[rec(1)])
    C().run(conn, now=T0)
    r = C().run(conn, now=T0 + timedelta(minutes=5), force=True)
    assert r.status == "ok" and len(C.fetch_calls) == 2


def test_next_run_fetches_since_previous_watermark(conn):
    C = make(records=[rec(1)])
    C().run(conn, now=T0)
    t1 = T0 + timedelta(minutes=30)
    r = C().run(conn, now=t1)
    assert r.status == "ok"
    assert C.fetch_calls[-1] == T0 - timedelta(minutes=10)
    assert r.since == T0 - timedelta(minutes=10)
    assert state(conn, "fake")["watermark"] == t1 - timedelta(minutes=10)
    assert (r.added, r.unchanged) == (0, 1), "the overlap re-fetch is idempotent"


def test_watermark_never_moves_backwards(conn):
    C = make(records=[rec(1)])
    C().run(conn, now=T0)
    C().run(conn, now=T0 - timedelta(hours=1), force=True)  # clock went backwards
    assert state(conn, "fake")["watermark"] == T0 - timedelta(minutes=10)


def test_full_history_source_has_no_since(conn, monkeypatch):
    monkeypatch.setenv("THREATLENS_INITIAL_LOOKBACK_DAYS", "30")
    C = make(initial_lookback=None, records=[rec(1)])
    r = C().run(conn, now=T0)
    assert r.since is None and C.fetch_calls == [None], "the env override does not apply to full-history sources"


def test_lookback_env_override(conn, monkeypatch):
    monkeypatch.setenv("THREATLENS_INITIAL_LOOKBACK_DAYS", "30")
    C = make(records=[])
    C().run(conn, now=T0)
    assert C.fetch_calls == [T0 - timedelta(days=30)]
    monkeypatch.setenv("THREATLENS_INITIAL_LOOKBACK_DAYS", "many")
    C2 = make(name="fake2", records=[])
    C2().run(conn, now=T0)
    assert C2.fetch_calls == [T0 - timedelta(days=365)], "a bad override is ignored, not fatal"


def test_interval_change_in_code_updates_source_state(conn):
    make(interval_minutes=30)().run(conn, now=T0)
    make(interval_minutes=60)().run(conn, now=T0)
    assert state(conn, "fake")["interval_minutes"] == 60


# -- failures -----------------------------------------------------------------

def test_fetch_failure_is_recorded_and_watermark_kept(conn):
    C = make(records=[rec(1)])
    C().run(conn, now=T0)
    C.fail_fetch = RuntimeError("boom")
    t1 = T0 + timedelta(hours=1)
    r = C().run(conn, now=t1)
    assert r.status == "failed" and r.error == "RuntimeError: boom"
    s = state(conn, "fake")
    assert s["watermark"] == T0 - timedelta(minutes=10)
    assert s["last_run_at"] == t1 and s["last_success_at"] == T0
    assert s["consecutive_failures"] == 1 and s["last_error"] == "RuntimeError: boom"
    # a later success clears the failure state
    C.fail_fetch = None
    C().run(conn, now=t1 + timedelta(hours=1))
    s = state(conn, "fake")
    assert s["consecutive_failures"] == 0 and s["last_error"] is None


def test_one_bad_record_is_dropped_others_stored(conn):
    C = make(records=[rec(1), rec(2, "BAD"), rec(3, "SKIP"), rec(4)])
    r = C().run(conn, now=T0)
    assert r.status == "ok"
    assert (r.fetched, r.added, r.convert_errors, r.skipped_records) == (4, 2, 1, 1)
    assert r.warnings and "unreadable record" in r.warnings[0]
    assert count(conn) == 2


def test_all_records_bad_fails_the_source(conn):
    C = make(records=[rec(1, "BAD"), rec(2, "BAD")])
    r = C().run(conn, now=T0)
    assert r.status == "failed" and "all 2 records failed to convert" in r.error
    assert state(conn, "fake")["watermark"] is None


def test_batches_and_change_notes(conn):
    C = make(records=[rec(n) for n in range(1, 8)], batch_size=3)
    r = C().run(conn, now=T0)
    assert r.added == 7 and count(conn) == 7
    C.records = [rec(1, "Flaw number 1, now with a longer title")]
    r = C().run(conn, now=T0 + timedelta(hours=1))
    assert r.updated == 1 and r.changes == ["cve:CVE-2026-00001: title changed"]


# -- runner -------------------------------------------------------------------

def test_run_all_isolates_failures_and_records_partial(conn):
    A = make("a", records=[rec(1)], fail_fetch=RuntimeError("down"))
    B = make("b", records=[rec(2)])
    summary = runner.run_all(conn, [A, B], now=T0)
    assert summary.result == "partial"
    assert [r.status for r in summary.reports] == ["failed", "ok"]
    assert count(conn) == 1, "B stored its item although A failed first"
    row = conn.execute("SELECT * FROM runs WHERE id=%s", (summary.run_id,)).fetchone()
    assert row["result"] == "partial" and row["sources_run"] == ["a", "b"]
    assert (row["added"], row["updated"]) == (1, 0)
    assert row["notes"]["failed"] == ["a"] and row["notes"]["due"] == 2
    assert row["notes"]["sources"]["a"]["error"] == "RuntimeError: down"
    assert row["notes"]["sources"]["b"]["watermark"].startswith("2026-11-17T08:50")
    assert row["finished_at"] is not None and row["db_bytes"] > 0


def test_run_all_every_source_failed_is_failed(conn):
    A = make("a", fail_fetch=RuntimeError("x"))
    B = make("b", fail_fetch=RuntimeError("y"))
    assert runner.run_all(conn, [A, B], now=T0).result == "failed"


def test_run_all_nothing_due_is_ok_with_empty_sources(conn):
    A = make("a", records=[rec(1)])
    runner.run_all(conn, [A], now=T0)
    summary = runner.run_all(conn, [A], now=T0 + timedelta(minutes=1))
    assert summary.result == "ok" and summary.ran == []
    row = conn.execute("SELECT * FROM runs WHERE id=%s", (summary.run_id,)).fetchone()
    assert row["sources_run"] == [] and row["result"] == "ok"


def test_run_all_survives_a_collector_that_crashes_in_init(conn):
    class Broken(Fake):
        name = "broken"
        records = [rec(1)]
        fetch_calls = []

        def __init__(self, http=None):
            raise RuntimeError("cannot construct")

    B = make("b", records=[rec(2)])
    summary = runner.run_all(conn, [Broken, B], now=T0)
    assert summary.result == "partial"
    assert summary.reports[0].error == "RuntimeError: cannot construct"
    assert count(conn) == 1


def test_classify():
    from threatlens.collectors import CollectorReport as R
    assert runner.classify([]) == "ok"
    assert runner.classify([R("a", "skipped")]) == "ok"
    assert runner.classify([R("a", "ok"), R("b", "failed")]) == "partial"
    assert runner.classify([R("a", "failed"), R("b", "skipped")]) == "failed"


# -- registry and CLI ---------------------------------------------------------

@pytest.fixture
def clean_registry(monkeypatch):
    monkeypatch.setattr("threatlens.collectors.REGISTRY", {})
    monkeypatch.setattr("threatlens.collectors._MODULES", ())
    import threatlens.collectors as pkg
    return pkg.REGISTRY


def test_register_rejects_duplicates_and_nameless(clean_registry):
    A = register(make("a"))
    assert clean_registry == {"a": A}
    register(A)  # the same class twice is fine
    with pytest.raises(ValueError, match="already registered"):
        register(make("a"))
    with pytest.raises(ValueError, match="no `name`"):
        register(type("Nameless", (Fake,), {"name": ""}))


def test_cli_list_and_unknown_source(clean_registry, capsys):
    register(make("a", initial_lookback=None))
    register(make("b", interval_minutes=1440))
    assert runner.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "a " in out and "everything" in out and "1440 min" in out and "365 days" in out
    assert runner.main(["--source", "zzz", "--dsn", "postgresql://x"]) == 2
    assert "unknown source(s): zzz" in capsys.readouterr().err


def test_cli_runs_and_exit_codes(clean_registry, conn, dsn, capsys):
    register(make("a", records=[rec(1)]))
    register(make("b", fail_fetch=RuntimeError("down")))
    assert runner.main(["--dsn", dsn, "--source", "a"]) == 0
    assert "run " in capsys.readouterr().out
    assert runner.main(["--dsn", dsn, "--source", "b"]) == 1
    out = capsys.readouterr().out
    assert "ERROR RuntimeError: down" in out and ": failed" in out
    assert runner.main(["--dsn", dsn, "--force"]) == 0, "a + b together is partial, exit 0"
    assert runner.main(["--dsn", dsn]) == 0, "nothing due"


def test_cli_without_dsn(clean_registry, monkeypatch, capsys):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert runner.main([]) == 2
