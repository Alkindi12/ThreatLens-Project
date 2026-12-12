"""Measurement (issue #17): per-day counts, budget estimates, per-source totals, freshness,
G1 checks, traffic counting, status.json metrics, output formats."""
import json
import math
from datetime import datetime, timedelta, timezone

import pytest
from psycopg.types.json import Jsonb

from threatlens import db, report
from threatlens.model import Item, ItemType, SourceRef, item_id
from threatlens.publish import write_status
from threatlens.run import run_all
from threatlens.collectors import Collector

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
DAY1 = NOW - timedelta(days=2)
DAY2 = NOW - timedelta(days=1)


def add_run(conn, start, seconds, result="ok", *, added=0, updated=0, sources=None, traffic=None, db_bytes=1000):
    notes = {"sources": sources or {}}
    if traffic is not None:
        notes["traffic"] = traffic
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO runs (started_at, finished_at, result, added, updated, duration_s, db_bytes, notes)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (start, start + timedelta(seconds=seconds), result, added, updated, seconds, db_bytes, Jsonb(notes)))
    conn.commit()


def item(n, published, first_seen, *, type_=ItemType.VULNERABILITY, source="cve_program"):
    c = f"CVE-2026-{n:05d}"
    it = Item(id=item_id(cve=c) if type_ != ItemType.NEWS else f"news:{n}", type=type_, title=c, identifiers=[c],
              published_at=published,
              sources=[SourceRef(source=source, url=f"https://example.org/{n}", fetched_at=first_seen or published)])
    return it


@pytest.fixture
def history(conn):
    src = lambda status, fetched=10, added=1, dur=2.0: {"status": status, "fetched": fetched, "added": added,  # noqa: E731
                                                        "updated": 0, "duration_s": dur}
    # day 1: two runs 3 minutes apart (their compute windows overlap), one failed
    add_run(conn, DAY1, 30, sources={"nvd": src("ok"), "epss": src("skipped")},
            traffic={"read_bytes": 1000, "rows_written": 2}, added=1)
    add_run(conn, DAY1 + timedelta(minutes=3), 90, "failed", sources={"nvd": src("failed", 0, 0, 1.0)},
            traffic={"read_bytes": 0, "rows_written": 0})
    # day 2: one run without traffic notes (older format), one partial
    add_run(conn, DAY2, 20, sources={"nvd": src("ok", 5, 2, 3.0)}, added=2, db_bytes=2000)
    add_run(conn, DAY2 + timedelta(hours=3), 10, "partial", sources={"nvd": src("ok")},
            traffic={"read_bytes": 500, "rows_written": 0}, db_bytes=2500)
    add_run(conn, NOW - timedelta(days=9), 10)            # outside a 7-day window
    db.ensure_source(conn, "nvd")
    db.record_success(conn, "nvd", NOW - timedelta(hours=2), at=NOW - timedelta(hours=2))
    return conn


def test_per_day_counts_and_estimates(history, monkeypatch):
    monkeypatch.setattr(report, "_avg_row_bytes", lambda cur: 100)
    rep = report.build(history, days=7, now=NOW)
    d1, d2 = rep.days
    assert (d1.day, d1.runs, d1.ok, d1.failed, d1.partial) == (DAY1.date().isoformat(), 2, 1, 1, 0)
    assert (d2.runs, d2.ok, d2.partial, d2.runs_without_traffic) == (2, 1, 1, 1)
    assert d1.avg_duration_s == 60.0 and d1.max_duration_s == 90.0 and d2.db_bytes == 2500, "the day's last size reading"
    # Actions: ceil((30+45)/60)=2, ceil((90+45)/60)=3, +1 publish each, all on ubuntu-slim; + nightly backup
    assert d1.actions_minutes == 2 + 1 + 3 + 1
    assert d1.actions_usd == round(7 * report.RATE_SLIM + report.BACKUP_USD_NIGHT, 4)
    # compute: 0:00:00-0:00:30 (+5 min idle = 0:05:30) and 0:03:00-0:04:30 (+5 = 0:09:30) merge into 9.5 min
    assert d1.neon_cu_hours == round(9.5 / 60 * report.NEON_CU, 3)
    # data out: read 1000 + 2 rows x 100 + weekly full backup share + nightly state backup
    assert d1.data_out_bytes == 1000 + 200 + 0 // 7 + report.STATE_BACKUP_BYTES
    t = rep.totals
    assert (t["runs"], t["ok"], t["partial"], t["failed"]) == (4, 2, 1, 1)
    assert t["success_rate"] == 0.75 and t["runs_without_traffic"] == 1


def test_budget_projection(history, monkeypatch):
    monkeypatch.setattr(report, "_avg_row_bytes", lambda cur: 100)
    rep = report.build(history, days=7, now=NOW)
    actions = next(b for b in rep.budget if b["budget"].startswith("GitHub"))
    per_day = sum(d.actions_usd for d in rep.days) / 2
    assert actions["unit"] == "USD" and actions["limit"] == 12.0
    assert actions["per_day"] == round(per_day, 3) and actions["per_month"] == round(per_day * 30, 1)
    assert actions["share"] == round(per_day * 30 / report.ACTIONS_INCLUDED_USD, 3)
    storage = next(b for b in rep.budget if b["budget"] == "Neon storage")
    assert storage["per_month"] == rep.totals["db_bytes"]


def test_per_source_skips_skipped_and_counts_failures(history):
    rep = report.build(history, days=7, now=NOW)
    assert [s["source"] for s in rep.sources] == ["nvd"], "a skipped source is not a run"
    nvd = rep.sources[0]
    assert (nvd["runs"], nvd["failed"], nvd["fetched"], nvd["added"]) == (4, 1, 25, 4)
    assert nvd["max_s"] == 3.0 and nvd["last_success_h"] == 2.0 and nvd["failing_now"] == 0


def test_freshness_and_g1(conn):
    for n in range(10):      # vulnerabilities stored 30 min after publication, one after 5 hours
        lag = timedelta(hours=5) if n == 9 else timedelta(minutes=30)
        db.upsert_items(conn, [item(n, NOW - timedelta(days=1), None)], now=NOW - timedelta(days=1) + lag)
    db.upsert_items(conn, [item(100, NOW - timedelta(hours=10), None, type_=ItemType.NEWS, source="ncsc")],
                    now=NOW - timedelta(hours=10) + timedelta(minutes=20))
    db.upsert_items(conn, [item(200, NOW - timedelta(days=400), None, source="cisa_kev")], now=NOW - timedelta(days=1))
    add_run(conn, NOW - timedelta(hours=1), 5, sources={"cisa_kev": {"status": "ok", "fetched": 2, "added": 1,
                                                                    "updated": 0, "duration_s": 1}})
    rep = report.build(conn, days=7, now=NOW, g1=True)
    fresh = {f["kind"]: f for f in rep.freshness}
    assert fresh["vulnerability"]["items"] == 10 and fresh["vulnerability"]["p50_min"] == 30.0
    assert fresh["vulnerability"]["p90_min"] > 30.0
    assert fresh["news"]["p50_min"] == 20.0
    assert "exploited" not in json.dumps(rep.freshness), "the 400-day-old KEV item is not a freshness sample"
    checks = {c["check"]: c for c in rep.g1}
    assert checks["run success rate (ok or partial)"]["passed"] is True
    assert checks["freshness news (90 % of items within)"]["passed"] is True
    assert checks["CISA KEV coverage (stored / catalog)"]["value"] == "1 / 2"
    assert checks["CISA KEV coverage (stored / catalog)"]["passed"] is False
    assert checks["source links work"]["passed"] is None


def test_empty_database(conn):
    rep = report.build(conn, days=1, now=NOW, g1=True)
    assert rep.days == [] and rep.totals["success_rate"] is None and rep.totals["bytes_per_item"] is None
    assert all(c["passed"] in (False, None) for c in rep.g1)
    assert "0 runs" in report.render(rep)


def test_g1_freshness_without_items_is_no_data_not_fail(conn):
    """A quiet news day (nothing published) is not measured, so it must not read as FAIL."""
    rep = report.build(conn, days=1, now=NOW, g1=True)
    news = next(c for c in rep.g1 if c["check"] == "freshness news (90 % of items within)")
    assert news["passed"] is None and news["result"] == "no data" and "no news items" in news["note"]
    text = report.render(rep)
    line = next(l for l in text.splitlines() if l.startswith("freshness news"))
    assert "no data" in line and "FAIL" not in line
    assert "no news items published in the period" in text
    md = report.render(rep, markdown=True)
    assert "| no data |" in md


def test_traffic_is_counted_and_stored(conn):
    class One(Collector):
        name = "one"
        interval_minutes = 30
        initial_lookback = timedelta(days=1)

        def fetch(self, since):
            yield {"n": 1}

        def convert(self, raw):
            return item(raw["n"], NOW, None)

    db.upsert_items(conn, [item(1, NOW, None)], now=NOW)
    summary = run_all(conn, [One], now=NOW, force=True)
    with conn.cursor() as cur:
        cur.execute("SELECT notes->'traffic' AS t FROM runs WHERE id = %s", (summary.run_id,))
        t = cur.fetchone()["t"]
    assert t["read_bytes"] > 50, "the stored row was read back for the merge"
    assert t["rows_written"] >= 0 and set(t) == {"read_bytes", "rows_written"}
    db.reset_traffic()
    db.upsert_items(conn, [item(2, NOW, None)], now=NOW)
    assert db.traffic == {"read_bytes": 0, "rows_written": 1}, "a new row: nothing read back, one written"


def test_status_json_has_metrics(history, tmp_path):
    write_status(history, tmp_path, {"mode": "no-change"}, now=NOW)
    m = json.loads((tmp_path / "status.json").read_bytes())["metrics"]
    assert set(m) == {"runs_24h", "success_rate_24h", "items", "db_bytes", "budget_share"}
    assert m["runs_24h"] == 2 and m["success_rate_24h"] == 1.0, "ok and partial both count as success"


def test_history_for_graphs(history, tmp_path):
    h = report.history(history, now=NOW)
    assert (h["hours"], h["days_back"]) == (48, 14)
    # runs in the last 48 h: the two of day 2 (day 1 is exactly 48 h back and included), oldest first
    starts = [r["started"] for r in h["runs"]]
    assert starts == sorted(starts) and all(s.endswith("Z") for s in starts)
    assert [r["result"] for r in h["runs"]] == ["ok", "failed", "ok", "partial"]
    assert h["runs"][1] == {"started": (DAY1 + timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "result": "failed", "duration_s": 90.0, "added": 0, "updated": 0}
    days = {d["day"]: d for d in h["days"]}
    assert set(days) == {DAY1.date().isoformat(), DAY2.date().isoformat(), (NOW - timedelta(days=9)).date().isoformat()}
    assert days[DAY2.date().isoformat()]["db_bytes"] == 2500 and days[DAY2.date().isoformat()]["added"] == 2
    write_status(history, tmp_path, {"mode": "no-change"}, now=NOW)
    doc = json.loads((tmp_path / "status.json").read_bytes())
    assert doc["history"]["runs"] == h["runs"], "status.json carries the graphs' data"
    assert len(json.dumps(doc["history"])) < 20_000, "small: read on every page load"


def test_render_formats(history):
    rep = report.build(history, days=7, now=NOW, g1=True)
    text = report.render(rep)
    for heading in ("Free-plan budget", "Per day", "Per source", "Freshness", "Gate G1 checks"):
        assert heading in text
    md = report.render(rep, markdown=True)
    assert "### Per source" in md and "| source | runs |" in md and "|---|" in md
    assert "estimates" in md


def test_cli(dsn, history, capsys):
    assert report.main(["--dsn", dsn, "--days", "0"]) == 2
    # the CLI counts back from the real clock: reach back past the fixed test runs (oldest NOW - 9 days)
    days = (datetime.now(timezone.utc) - NOW).days + 30
    assert report.main(["--dsn", dsn, "--format", "json", "--days", str(days)]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["totals"]["runs"] == 5 and len(doc["budget"]) == 4


def test_hourly_schedule_fits_the_free_compute():
    """24 hourly runs of about a minute each, on ubuntu-slim, plus backups: well under $12 a month (#44)."""
    per_run = (math.ceil((40 + report.JOB_OVERHEAD_S) / 60) + report.PUBLISH_JOB_MINUTES) * report.RATE_SLIM
    month = (24 * per_run + report.BACKUP_USD_NIGHT) * 30
    assert month < 0.5 * report.ACTIONS_INCLUDED_USD, month
