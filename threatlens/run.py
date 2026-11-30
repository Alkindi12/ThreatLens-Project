"""Run every due collector once and record the run.

    python -m threatlens.run                 # all due sources, DATABASE_URL
    python -m threatlens.run --force         # ignore the due-check
    python -m threatlens.run --source cisa_kev --source nvd
    python -m threatlens.run --list

Exit code: 0 when the run is ok or partial, 1 when every due source failed
(or the run itself could not start), 2 for a usage error. A single failing
source is recorded in the runs table and in source_state, not in the exit
code, so the scheduled workflow turns red only for a real outage.
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Sequence

import httpx
import psycopg

from . import db, http, redact
from .collectors import Collector, CollectorReport, load_all

log = logging.getLogger(__name__)


@dataclass
class RunSummary:
    run_id: int
    result: str                       # ok | partial | failed
    reports: list[CollectorReport] = field(default_factory=list)

    @property
    def ran(self) -> list[CollectorReport]:
        return [r for r in self.reports if r.status != "skipped"]

    @property
    def failed(self) -> list[CollectorReport]:
        return [r for r in self.reports if r.status == "failed"]

    @property
    def added(self) -> int:
        return sum(r.added for r in self.reports)

    @property
    def updated(self) -> int:
        return sum(r.updated for r in self.reports)


def classify(reports: Sequence[CollectorReport]) -> str:
    ran = [r for r in reports if r.status != "skipped"]
    failed = [r for r in ran if r.status == "failed"]
    if not ran or not failed:
        return "ok"
    if len(failed) == len(ran):
        return "failed"
    return "partial"


def run_all(
    conn: psycopg.Connection,
    collectors: Sequence[type[Collector]],
    *,
    now: datetime | None = None,
    force: bool = False,
    client: httpx.Client | None = None,
) -> RunSummary:
    """Run the given collectors in order. One failure never stops the others."""
    now = now or datetime.now(timezone.utc)
    run_id = db.start_run(conn)
    db.reset_traffic()
    reports: list[CollectorReport] = []
    own_client = client is None
    client = client or http.client()
    try:
        for cls in collectors:
            try:
                reports.append(cls(http=client).run(conn, now=now, force=force))
            except Exception as exc:  # Collector.run should not raise; this is the last net
                log.exception("%s: crashed outside run()", getattr(cls, "name", cls.__name__))
                conn.rollback()
                reports.append(CollectorReport(source=getattr(cls, "name", cls.__name__), status="failed",
                                               error=f"{type(exc).__name__}: {exc}"[:2000]))
    finally:
        if own_client:
            client.close()

    summary = RunSummary(run_id=run_id, result=classify(reports), reports=reports)
    notes: dict[str, Any] = {
        "sources": {r.source: r.as_dict() for r in reports},
        "due": len(summary.ran),
        "failed": [r.source for r in summary.failed],
        # estimate for the Neon data-out budget (#17): bytes the collectors read back,
        # rows written (the next export reads each of those once)
        "traffic": dict(db.traffic),
    }
    db.finish_run(conn, run_id, result=summary.result, sources_run=[r.source for r in summary.ran],
                  added=summary.added, updated=summary.updated, notes=notes)
    return summary


_CONTROL = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")


def summary_safe(text: str) -> str:
    """One line with no backticks: the workflow prints this inside a ``` fence in the job summary,
    and error text can come from a source (a zip member's name, a record's value). A line break
    plus ``` would close the fence and turn the rest into live Markdown (pentest TL-2026-03)."""
    return _CONTROL.sub(" ⏎ ", text).replace("`", "'")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.run", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", action="append", metavar="NAME", help="run only this source (repeatable)")
    ap.add_argument("--force", action="store_true", help="run even if not due")
    ap.add_argument("--list", action="store_true", help="list registered sources and exit")
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"), help="database URL (default: $DATABASE_URL)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    redact.install_logging_filter()

    registry = load_all()
    if args.list:
        for name, cls in registry.items():
            first = f"{cls.initial_lookback.days} days" if cls.initial_lookback else "everything"
            print(f"{name:20s} every {cls.interval_minutes:4d} min  first run: {first}")
        if not registry:
            print("no sources registered yet")
        return 0
    if args.source:
        unknown = [s for s in args.source if s not in registry]
        if unknown:
            print(f"unknown source(s): {', '.join(unknown)}; known: {', '.join(registry) or 'none'}", file=sys.stderr)
            return 2
        collectors = [registry[s] for s in args.source]
    else:
        collectors = list(registry.values())
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2

    with db.connect(args.dsn) as conn:
        summary = run_all(conn, collectors, force=args.force)
    for r in summary.reports:
        line = f"{r.source:20s} {r.status:8s}"
        if r.status != "skipped":
            line += f" fetched={r.fetched} added={r.added} updated={r.updated} unchanged={r.unchanged} {r.duration_s:.1f}s"
        if r.error:
            line += f"  ERROR {r.error}"
        print(summary_safe(line))
    print(f"run {summary.run_id}: {summary.result} (due {len(summary.ran)}, added {summary.added}, updated {summary.updated})")
    return 1 if summary.result == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
