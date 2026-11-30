"""Measurement: runs, sources, database size, free-plan budget, G1 evidence (issue #17).

    python -m threatlens.report                    # last 7 days, text
    python -m threatlens.report --days 1 --format markdown   # for the workflow summary
    python -m threatlens.report --days 7 --g1      # adds the gate G1 checks
    python -m threatlens.report --format json

Everything comes from the `runs`, `items` and `source_state` tables; the heavy work
(grouping, percentiles) runs inside the database, so the report itself costs a few KB
of data out.

Neon compute and data out are ESTIMATES (design decision 2026-11-18: no Neon API key,
which would give full control of the account). Compare them with the Neon console
during the trial:
  compute   each run's active time plus Neon's 5-minute idle time before it sleeps,
            overlapping windows merged, x 0.25 CU (the project's fixed size)
  data out  bytes the collectors read back (counted per run since step 19), plus each
            written row once for the next export, plus the backups
GitHub Actions is estimated the way GitHub bills (verified 2026-11-18, issue #44): every
job rounded up to whole minutes, priced by runner, against the $12 a month of compute
included with GitHub Free for private repositories. Hourly update and publish jobs run
on the 1-core ubuntu-slim runner ($0.002/min); the backup dump on a standard 2-core
runner ($0.006/min). Pull-request CI is not in the runs table and is left out
(about $0.50 a month).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any

import psycopg

from . import db

# free-plan limits (verified 2026-11-17; see the proposal doc, section 16.2)
ACTIONS_INCLUDED_USD = 12.0       # GitHub Free, private repository: included compute per month
RATE_STANDARD = 0.006             # USD per minute, Linux 2-core (ubuntu-24.04 / ubuntu-latest)
RATE_SLIM = 0.002                 # USD per minute, Linux 1-core (ubuntu-slim)
NEON_CU_HOURS_MONTH = 100
NEON_DATA_OUT_MONTH = 5_000_000_000
NEON_STORAGE = 1_000_000_000
NEON_CU = 0.25                    # the project's fixed compute size
NEON_IDLE = timedelta(minutes=5)  # Neon Free scale-to-zero delay (fixed)
JOB_OVERHEAD_S = 45               # checkout, Python environment, locked install (update job)
PUBLISH_JOB_MINUTES = 1           # the publish job of update.yml, every run (ubuntu-slim)
BACKUP_USD_NIGHT = 2 * RATE_STANDARD + 1 * RATE_SLIM   # dump job (PostgreSQL client install) + upload job
STATE_BACKUP_BYTES = 1_000_000    # nightly state backup, generous
# gate G1 (proposal section 12, issue #18)
G1_SUCCESS = 0.98
G1_FRESH = {"vulnerability": timedelta(hours=2), "news": timedelta(hours=1)}
VULN_TYPES = ("vulnerability", "exploited_vulnerability")


@dataclass
class Day:
    day: str
    runs: int = 0
    ok: int = 0
    partial: int = 0
    failed: int = 0
    avg_duration_s: float | None = None
    max_duration_s: float | None = None
    added: int = 0
    updated: int = 0
    db_bytes: int | None = None
    actions_minutes: int = 0          # billed minutes of the update and publish jobs
    actions_usd: float = 0.0
    neon_cu_hours: float = 0.0
    data_out_bytes: int = 0
    runs_without_traffic: int = 0


@dataclass
class Report:
    since: str
    until: str
    days: list[Day] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)
    budget: list[dict[str, Any]] = field(default_factory=list)
    freshness: list[dict[str, Any]] = field(default_factory=list)
    g1: list[dict[str, Any]] | None = None


def _merge_windows(windows: list[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    out: list[tuple[datetime, datetime]] = []
    for start, end in sorted(windows):
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def _avg_row_bytes(cur: psycopg.Cursor) -> int:
    """Average text size of an item row, from up to 2,000 rows (server-side; one number back)."""
    cur.execute("SELECT avg(octet_length(row_to_json(i)::text)) AS b FROM (SELECT * FROM items LIMIT 2000) i")
    b = cur.fetchone()["b"]
    return int(b) if b is not None else 0


def build(conn: psycopg.Connection, *, days: int = 7, now: datetime | None = None, g1: bool = False) -> Report:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    rep = Report(since=since.isoformat(), until=now.isoformat())
    with conn.cursor() as cur:
        cur.execute("""SELECT started_at, finished_at, result, duration_s, db_bytes, added, updated,
                              notes->'traffic' AS traffic
                       FROM runs WHERE started_at >= %s AND started_at < %s AND finished_at IS NOT NULL
                       ORDER BY started_at""", (since, now))
        runs = cur.fetchall()
        cur.execute("""SELECT s.key AS source, count(*) AS runs,
                              count(*) FILTER (WHERE s.value->>'status' = 'failed') AS failed,
                              coalesce(sum((s.value->>'fetched')::bigint), 0) AS fetched,
                              coalesce(sum((s.value->>'added')::bigint), 0) AS added,
                              coalesce(sum((s.value->>'updated')::bigint), 0) AS updated,
                              round(avg((s.value->>'duration_s')::numeric), 1) AS avg_s,
                              max((s.value->>'duration_s')::numeric) AS max_s
                       FROM runs r, jsonb_each(r.notes->'sources') s
                       WHERE r.started_at >= %s AND r.started_at < %s AND r.finished_at IS NOT NULL
                         AND s.value->>'status' IS DISTINCT FROM 'skipped'
                       GROUP BY 1 ORDER BY 1""", (since, now))
        per_source = cur.fetchall()
        cur.execute("SELECT source, last_success_at, consecutive_failures FROM source_state ORDER BY source")
        health = {r["source"]: r for r in cur.fetchall()}
        cur.execute("SELECT count(*) AS n, pg_database_size(current_database()) AS b FROM items")
        r = cur.fetchone()
        items, size = int(r["n"]), int(r["b"])
        row_bytes = _avg_row_bytes(cur)
        cur.execute("""SELECT CASE WHEN type::text = ANY(%s) THEN 'vulnerability' ELSE type::text END AS kind,
                              count(*) AS n,
                              percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM first_seen_at - published_at)) AS p50,
                              percentile_cont(0.9) WITHIN GROUP (ORDER BY extract(epoch FROM first_seen_at - published_at)) AS p90
                       FROM items
                       WHERE published_at >= %s AND published_at < %s AND first_seen_at >= published_at
                       GROUP BY 1 ORDER BY 1""", (list(VULN_TYPES), since, now))
        fresh = cur.fetchall()
        kev = None
        if g1:
            cur.execute("""SELECT (s.value->>'fetched')::int AS catalog FROM runs r, jsonb_each(r.notes->'sources') s
                           WHERE s.key = 'cisa_kev' AND s.value->>'status' = 'ok' AND (s.value->>'fetched')::int > 0
                           ORDER BY r.started_at DESC LIMIT 1""")
            row = cur.fetchone()
            cur.execute("""SELECT count(*) AS stored FROM items WHERE sources @> '[{"source": "cisa_kev"}]'""")
            kev = (row["catalog"] if row else None, int(cur.fetchone()["stored"]))
    conn.commit()

    # per day
    by_day: dict[date, Day] = {}
    windows: dict[date, list[tuple[datetime, datetime]]] = {}
    for r in runs:
        d = r["started_at"].astimezone(timezone.utc).date()
        day = by_day.setdefault(d, Day(day=d.isoformat()))
        day.runs += 1
        res = r["result"] if r["result"] in ("ok", "partial") else "failed"
        setattr(day, res, getattr(day, res) + 1)
        day.added += r["added"]
        day.updated += r["updated"]
        if r["db_bytes"] is not None:
            day.db_bytes = int(r["db_bytes"])
        dur = float(r["duration_s"] or 0)
        day.max_duration_s = max(day.max_duration_s or 0.0, dur)
        day.avg_duration_s = (day.avg_duration_s or 0.0) + dur          # summed; divided below
        billed = math.ceil((dur + JOB_OVERHEAD_S) / 60) + PUBLISH_JOB_MINUTES
        day.actions_minutes += billed
        day.actions_usd += billed * RATE_SLIM
        windows.setdefault(d, []).append((r["started_at"], r["finished_at"] + NEON_IDLE))
        t = r["traffic"]
        if t:
            day.data_out_bytes += int(t.get("read_bytes", 0)) + int(t.get("rows_written", 0)) * row_bytes
        else:
            day.runs_without_traffic += 1
    full_backup = items * row_bytes
    for d, day in by_day.items():
        day.avg_duration_s = round(day.avg_duration_s / day.runs, 1) if day.runs else None
        day.neon_cu_hours = round(sum((e - s).total_seconds() for s, e in _merge_windows(windows[d])) / 3600 * NEON_CU, 3)
        day.actions_usd = round(day.actions_usd + BACKUP_USD_NIGHT, 4)
        day.data_out_bytes += full_backup // 7 + STATE_BACKUP_BYTES
    rep.days = [by_day[d] for d in sorted(by_day)]

    # sources
    for s in per_source:
        h = health.get(s["source"])
        age = (now - h["last_success_at"]).total_seconds() / 3600 if h and h["last_success_at"] else None
        rep.sources.append({
            "source": s["source"], "runs": int(s["runs"]), "failed": int(s["failed"]),
            "fetched": int(s["fetched"]), "added": int(s["added"]), "updated": int(s["updated"]),
            "avg_s": float(s["avg_s"]) if s["avg_s"] is not None else None,
            "max_s": float(s["max_s"]) if s["max_s"] is not None else None,
            "last_success_h": round(age, 1) if age is not None else None,
            "failing_now": int(h["consecutive_failures"]) if h else 0,
        })

    # totals and budget (monthly projection from the measured days)
    n_runs = sum(d.runs for d in rep.days)
    good = sum(d.ok + d.partial for d in rep.days)
    measured = max(len(rep.days), 1)
    rep.totals = {
        "runs": n_runs, "ok": sum(d.ok for d in rep.days), "partial": sum(d.partial for d in rep.days),
        "failed": sum(d.failed for d in rep.days),
        "success_rate": round(good / n_runs, 4) if n_runs else None,
        "items": items, "db_bytes": size, "bytes_per_item": size // items if items else None,
        "avg_row_bytes": row_bytes, "days_measured": len(rep.days),
        "runs_without_traffic": sum(d.runs_without_traffic for d in rep.days),
    }

    def line(name: str, per_day: float, limit: float, unit: str) -> dict[str, Any]:
        month = per_day * 30
        return {"budget": name, "per_day": round(per_day, 3), "per_month": round(month, 1), "limit": limit,
                "unit": unit, "share": round(month / limit, 3) if limit else None}

    rep.budget = [
        line("GitHub Actions compute (est.)", sum(d.actions_usd for d in rep.days) / measured, ACTIONS_INCLUDED_USD, "USD"),
        line("Neon compute (est.)", sum(d.neon_cu_hours for d in rep.days) / measured, NEON_CU_HOURS_MONTH, "CU-h"),
        line("Neon data out (est.)", sum(d.data_out_bytes for d in rep.days) / measured, NEON_DATA_OUT_MONTH, "bytes"),
        {"budget": "Neon storage", "per_day": None, "per_month": size, "limit": NEON_STORAGE, "unit": "bytes",
         "share": round(size / NEON_STORAGE, 3)},
    ]
    rep.freshness = [{"kind": f["kind"], "items": int(f["n"]),
                      "p50_min": round(float(f["p50"]) / 60, 1), "p90_min": round(float(f["p90"]) / 60, 1)}
                     for f in fresh]

    if g1:
        checks = [{"check": "run success rate (ok or partial)", "target": f">= {G1_SUCCESS:.0%}",
                   "value": None if rep.totals["success_rate"] is None else f"{rep.totals['success_rate']:.1%}",
                   "passed": rep.totals["success_rate"] is not None and rep.totals["success_rate"] >= G1_SUCCESS}]
        for kind, limit in G1_FRESH.items():
            f = next((x for x in rep.freshness if x["kind"] == kind), None)
            check = {"check": f"freshness {kind} (90 % of items within)",
                     "target": f"< {int(limit.total_seconds() // 60)} min",
                     "value": f["p90_min"] if f else None,
                     "passed": None if not f else f["p90_min"] * 60 < limit.total_seconds()}
            if not f:   # nothing published in the period: not measured, so neither a pass nor a fail
                check.update(result="no data", note=f"no {kind} items published in the period; "
                                                    "re-check over a longer window")
            checks.append(check)
        catalog, stored = kev or (None, 0)
        checks.append({"check": "CISA KEV coverage (stored / catalog)", "target": "100 %",
                       "value": f"{stored} / {catalog}" if catalog else None,
                       "passed": bool(catalog) and stored >= catalog})
        checks.append({"check": "source links work", "target": "sample of links answers", "value": None,
                       "passed": None, "note": "checked by hand during the G1 trial (#18)"})
        rep.g1 = checks
    return rep


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _mb(b: float | int | None) -> str:
    return "-" if b is None else f"{b / 1_000_000:,.1f} MB"


def _fmt_budget(b: dict[str, Any]) -> tuple[str, str, str, str]:
    if b["unit"] == "USD":
        return b["budget"], f"${b['per_day']:,.3f}", f"${b['per_month']:,.2f}", f"${b['limit']:,.0f} ({b['share']:.0%})"
    if b["unit"] == "bytes":
        per_day = _mb(b["per_day"]) if b["per_day"] is not None else "-"
        return b["budget"], per_day, _mb(b["per_month"]), f"{_mb(b['limit'])} ({b['share']:.0%})"
    return (b["budget"], f"{b['per_day']:,.2f} {b['unit']}", f"{b['per_month']:,.1f} {b['unit']}",
            f"{b['limit']:,} {b['unit']} ({b['share']:.0%})")


def _table(header: list[str], rows: list[list[Any]], markdown: bool) -> str:
    rows = [["-" if c is None else str(c) for c in r] for r in rows]
    if markdown:
        out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
        return "\n".join(out + ["| " + " | ".join(r) + " |" for r in rows])
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(header)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(header, widths))]
    lines += ["  ".join(c.ljust(w) for c, w in zip(r, widths)) for r in rows]
    return "\n".join(lines)


def render(rep: Report, *, markdown: bool = False) -> str:
    h = (lambda t: f"### {t}") if markdown else (lambda t: f"\n== {t} ==")
    t = rep.totals
    rate = "-" if t["success_rate"] is None else f"{t['success_rate']:.1%}"
    parts = [h(f"ThreatLens measurement, {rep.since[:16]} to {rep.until[:16]} UTC"),
             f"{t['runs']} runs ({t['ok']} ok, {t['partial']} partial, {t['failed']} failed; success {rate}); "
             f"{t['items']:,} items; database {_mb(t['db_bytes'])}"
             + (f" ({t['bytes_per_item']:,} bytes per item)" if t["bytes_per_item"] else "") + "."]
    if t["runs_without_traffic"]:
        parts.append(f"{t['runs_without_traffic']} runs predate traffic counting: data out is under-estimated.")
    parts += [h("Free-plan budget (monthly projection)"),
              _table(["budget", "per day", "per month", "limit (share)"], [list(_fmt_budget(b)) for b in rep.budget], markdown)]
    parts += [h("Per day"), _table(
        ["day", "runs", "ok", "partial", "failed", "avg s", "max s", "added", "updated", "db", "Actions min", "Actions $",
         "CU-h", "data out"],
        [[d.day, d.runs, d.ok, d.partial, d.failed, d.avg_duration_s, d.max_duration_s, d.added, d.updated,
          _mb(d.db_bytes), d.actions_minutes, f"{d.actions_usd:.3f}", d.neon_cu_hours, _mb(d.data_out_bytes)]
         for d in rep.days], markdown)]
    parts += [h("Per source"), _table(
        ["source", "runs", "failed", "fetched", "added", "updated", "avg s", "max s", "last success (h ago)", "failing now"],
        [[s["source"], s["runs"], s["failed"], s["fetched"], s["added"], s["updated"], s["avg_s"], s["max_s"],
          s["last_success_h"], s["failing_now"]] for s in rep.sources], markdown)]
    parts += [h("Freshness (first stored minus published, items published in the period)"), _table(
        ["kind", "items", "median min", "90 % within min"],
        [[f["kind"], f["items"], f["p50_min"], f["p90_min"]] for f in rep.freshness], markdown)]
    if rep.g1 is not None:
        mark = {True: "PASS", False: "FAIL", None: "by hand"}
        parts += [h("Gate G1 checks"), _table(
            ["check", "target", "value", "result"],
            [[c["check"], c["target"], c["value"], c.get("result") or mark[c["passed"]]] for c in rep.g1], markdown)]
        parts += [f"{c['check']}: {c['note']}." for c in rep.g1 if c.get("result") == "no data"]
    parts.append("Compute, data out and Actions cost are estimates; compare with the Neon console and GitHub billing.")
    return "\n\n".join(parts) + "\n"


def summary(conn: psycopg.Connection, *, now: datetime | None = None) -> dict[str, Any]:
    """Small last-24-hours block for status.json (no secrets: counts, sizes, shares)."""
    rep = build(conn, days=1, now=now)
    return {"runs_24h": rep.totals["runs"], "success_rate_24h": rep.totals["success_rate"],
            "items": rep.totals["items"], "db_bytes": rep.totals["db_bytes"],
            "budget_share": {b["budget"]: b["share"] for b in rep.budget}}


def history(conn: psycopg.Connection, *, now: datetime | None = None, days: int = 14,
            hours: int = 48) -> dict[str, Any]:
    """Small time series for the status page graphs (no secrets: times, counts, sizes, estimates).

    `runs`: every finished run of the last `hours` (the hourly strip); `days`: one row per UTC
    day of the last `days` that had runs (new items, database size, estimated data out).
    """
    now = now or datetime.now(timezone.utc)
    rep = build(conn, days=days, now=now)
    with conn.cursor() as cur:
        cur.execute("""SELECT started_at, result, duration_s, added, updated FROM runs
                       WHERE started_at >= %s AND started_at < %s AND finished_at IS NOT NULL
                       ORDER BY started_at""", (now - timedelta(hours=hours), now))
        runs = cur.fetchall()
    conn.commit()
    return {
        "hours": hours, "days_back": days,
        "runs": [{"started": r["started_at"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "result": r["result"], "duration_s": round(float(r["duration_s"] or 0), 1),
                  "added": r["added"], "updated": r["updated"]} for r in runs],
        "days": [{"day": d.day, "runs": d.runs, "ok": d.ok, "partial": d.partial, "failed": d.failed,
                  "added": d.added, "updated": d.updated, "db_bytes": d.db_bytes,
                  "data_out_bytes": d.data_out_bytes, "actions_usd": round(d.actions_usd, 4)}
                 for d in rep.days],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.report", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    ap.add_argument("--g1", action="store_true", help="add the gate G1 checks")
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"))
    args = ap.parse_args(argv)
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2
    if args.days < 1:
        print("--days must be at least 1", file=sys.stderr)
        return 2
    with db.connect(args.dsn) as conn:
        rep = build(conn, days=args.days, g1=args.g1)
    if args.format == "json":
        print(json.dumps(asdict(rep), default=str, indent=2))
    else:
        print(render(rep, markdown=args.format == "markdown"), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
