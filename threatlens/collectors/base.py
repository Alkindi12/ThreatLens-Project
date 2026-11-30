"""The collector framework (proposal section 5): fetch → convert → upsert → watermark.

A collector subclass declares its name, how often it should run and how far
back the very first run should look, and implements two methods:

    fetch(since)   -> iterable of raw records newer than `since`
    convert(raw)   -> Item, or None to skip a record

Everything else is shared and identical for every source: the due-check, the
"since" value, batching into the database, the watermark, failure recording
and the per-source report that ends up in the runs table.

Watermark rule: after a successful run the watermark is set to the time the
run started minus `overlap`. The next run asks for everything since then. The
overlap re-fetches a few minutes of records on purpose: the upsert is
idempotent, so this costs nothing and protects against source clock skew and
late indexing. The watermark never moves backwards.
"""

from __future__ import annotations

import logging
import os
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, ClassVar, Iterable

import httpx
import psycopg

from .. import db, http
from ..redact import redact
from ..model import Item

log = logging.getLogger(__name__)

LOOKBACK_ENV = "THREATLENS_INITIAL_LOOKBACK_DAYS"
MAX_WARNINGS = 5
MAX_CHANGES = 100


@dataclass
class CollectorReport:
    """What one collector did in one run. Serialised into runs.notes."""

    source: str
    status: str = "skipped"          # skipped | ok | failed
    fetched: int = 0                 # raw records received
    skipped_records: int = 0         # convert() returned None
    convert_errors: int = 0          # convert() raised; the record was dropped
    added: int = 0
    updated: int = 0
    unchanged: int = 0
    duration_s: float = 0.0
    since: datetime | None = None
    watermark: datetime | None = None
    not_modified: bool = False       # the feed answered 304; nothing to do
    not_found: int = 0               # enrich-only source: the item is not stored, so it was dropped
    retired: int = 0                 # removed by retention (archived) and not exploited: ignored
    revived: int = 0                 # removed by retention, now exploited: stored again
    rejected: int = 0                # stored items newly flagged REJECTED (step 8)
    unrejected: int = 0              # flagged items published again
    kev_removed: int = 0             # items CISA took off KEV: no longer exploited
    error: str | None = None
    warnings: list[str] = field(default_factory=list)
    changes: list[str] = field(default_factory=list)  # "id: note" for real updates, capped
    info: dict[str, Any] = field(default_factory=dict)  # source-specific facts (e.g. EPSS model version)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in ("since", "watermark"):
            d[k] = d[k].isoformat() if d[k] else None
        d["duration_s"] = round(self.duration_s, 2)
        return d

    def warn(self, message: str) -> None:
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(redact(message)[:500])


class Collector(ABC):
    """Base class for every source. Subclasses set the class attributes and implement fetch/convert."""

    name: ClassVar[str]
    interval_minutes: ClassVar[int] = 30
    #: How far back the first run looks. None means "everything the source has" (e.g. the full KEV list).
    initial_lookback: ClassVar[timedelta | None] = timedelta(days=365)
    overlap: ClassVar[timedelta] = timedelta(minutes=10)
    batch_size: ClassVar[int] = 500
    #: True for sources that only add data to items other sources created (EPSS): never insert.
    enrich_only: ClassVar[bool] = False

    def __init__(self, http: httpx.Client | None = None) -> None:
        self.http = http
        self.state: dict[str, Any] = {}          # the source_state row, set by run()
        self.not_modified = False                # set by conditional_get() on a 304
        self.new_http_cache: dict[str, str | None] | None = None  # validators to store after success
        self.conn: psycopg.Connection | None = None  # set by run(), for sources that read the DB in fetch()
        self.info: dict[str, Any] = {}           # copied into the report; fetch() may fill it
        self.new_cursor: dict[str, Any] | None = None  # source bookkeeping to store after success
        self.rejected: set[str] = set()          # item ids whose record is REJECTED (step 8), set by convert()
        self.published_again: set[str] = set()   # item ids flagged REJECTED but published again
        self._stored_rejected: set[str] = set()  # ids flagged REJECTED in the database, read by fetch()
        self.catalog_ids: set[str] | None = None # full-catalogue sources: every id they list (KEV)

    def conditional_get(self, url: str, **kwargs: Any) -> httpx.Response | None:
        """GET through the shared helper, sending the validators from the last success.

        Returns None on 304 Not Modified (and marks the run as not modified);
        otherwise returns the response and remembers its ETag / Last-Modified so
        they are stored when the run succeeds.
        """
        resp = http.get(
            url, client=self.http,
            etag=self.state.get("http_etag"), last_modified=self.state.get("http_last_modified"),
            **kwargs,
        )
        if resp.status_code == 304:
            self.not_modified = True
            log.info("%s: not modified since last fetch", self.name)
            return None
        self.new_http_cache = {"etag": resp.headers.get("ETag"), "last_modified": resp.headers.get("Last-Modified")}
        return resp

    # -- the two methods a source implements ---------------------------------
    @abstractmethod
    def fetch(self, since: datetime | None) -> Iterable[Any]:
        """Yield raw records newer than `since` (None = no lower bound)."""

    @abstractmethod
    def convert(self, raw: Any) -> Item | None:
        """Turn one raw record into an Item, or return None to skip it."""

    # -- shared template -----------------------------------------------------
    def lookback(self) -> timedelta | None:
        """The first-run window; THREATLENS_INITIAL_LOOKBACK_DAYS overrides it for sources that have one."""
        if self.initial_lookback is None:
            return None
        override = os.environ.get(LOOKBACK_ENV)
        if override:
            try:
                return timedelta(days=int(override))
            except ValueError:
                log.warning("ignoring %s=%r (not an integer)", LOOKBACK_ENV, override)
        return self.initial_lookback

    def since_for(self, state: dict[str, Any], now: datetime) -> datetime | None:
        if state.get("watermark") is not None:
            return state["watermark"]
        window = self.lookback()
        return now - window if window is not None else None

    def run(self, conn: psycopg.Connection, *, now: datetime | None = None, force: bool = False) -> CollectorReport:
        """Run this collector once if it is due (or `force`). Never raises; failures land in the report."""
        now = now or datetime.now(timezone.utc)
        report = CollectorReport(source=self.name)
        state = db.ensure_source(conn, self.name, interval_minutes=self.interval_minutes)
        self.state, self.not_modified, self.new_http_cache = state, False, None
        self.conn, self.info, self.new_cursor = conn, {}, None
        self.rejected, self.published_again = set(), set()   # item ids, filled by convert() (step 8)
        if not force and not db.is_due(state, now=now):
            log.info("%s: not due (last run %s, every %d min)", self.name, state["last_run_at"], state["interval_minutes"])
            return report

        report.since = self.since_for(state, now)
        started = time.monotonic()
        log.info("%s: fetching since %s", self.name, report.since.isoformat() if report.since else "the beginning")
        try:
            batch: list[Item] = []
            for raw in self.fetch(report.since):
                report.fetched += 1
                try:
                    item = self.convert(raw)
                except Exception as exc:  # one bad record must not sink the source
                    report.convert_errors += 1
                    report.warn(f"convert failed: {type(exc).__name__}: {exc}")
                    log.warning("%s: convert failed on record %d: %s", self.name, report.fetched, exc)
                    continue
                if item is None:
                    report.skipped_records += 1
                    continue
                batch.append(item)
                if len(batch) >= self.batch_size:
                    self._flush(conn, batch, report, now)
                    batch = []
            self._flush(conn, batch, report, now)
            if report.fetched and report.convert_errors == report.fetched:
                raise RuntimeError(f"all {report.fetched} records failed to convert; {report.warnings[0]}")
            self.finish(conn, report, now)

            watermark = now - self.overlap
            if state.get("watermark") is not None and watermark < state["watermark"]:
                watermark = state["watermark"]
            db.record_success(conn, self.name, watermark, at=now, http_cache=self.new_http_cache,
                              cursor=self.new_cursor)
            report.status, report.watermark, report.not_modified = "ok", watermark, self.not_modified
        except Exception as exc:
            conn.rollback()
            report.status = "failed"
            report.error = redact(f"{type(exc).__name__}: {exc}")[:2000]
            db.record_failure(conn, self.name, report.error, at=now)
            log.error("%s: failed: %s", self.name, report.error)
        report.info = dict(self.info)
        report.duration_s = time.monotonic() - started
        log.info(
            "%s: %s fetched=%d added=%d updated=%d unchanged=%d in %.1fs",
            self.name, report.status, report.fetched, report.added, report.updated, report.unchanged, report.duration_s,
        )
        return report

    def finish(self, conn: psycopg.Connection, report: CollectorReport, now: datetime) -> None:
        """After the last batch, in the same transaction: changes that no single record carries.
        Here: stored CVEs whose record is now REJECTED (or published again). Subclasses extend it."""
        for id_ in db.mark_rejected(conn, self.rejected, now=now, by=self.name):
            report.rejected += 1
            report.changes.append(f"{id_}: rejected")
        for id_ in db.unmark_rejected(conn, self.published_again, now=now):
            report.unrejected += 1
            report.changes.append(f"{id_}: published again (no longer rejected)")

    def _flush(self, conn: psycopg.Connection, batch: list[Item], report: CollectorReport, now: datetime) -> None:
        if not batch:
            return
        result = db.upsert_items(conn, batch, now=now, insert_new=not self.enrich_only)
        report.added += result.added
        report.updated += result.updated
        report.unchanged += result.unchanged
        report.not_found += result.not_found
        report.retired += result.retired
        report.revived += result.revived
        room = MAX_CHANGES - len(report.changes)
        if room > 0:
            report.changes.extend(result.notes[:room])
