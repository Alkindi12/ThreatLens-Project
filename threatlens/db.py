"""Database access: connection, upsert with change detection, source state, runs.

Upsert rule (README "Update in place"): an item fetched again updates the
stored one. `last_changed_at` and `change_note` move only when a field really
changed. Lists are merged, never shrunk. A missing value never erases a stored
one (a source without a score must not wipe NVD's score).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from . import tagging
from .redact import redact, redact_deep
from .model import Item, ItemType, SeverityOrigin, SourceRef

LIST_FIELDS = ("identifiers", "products", "vendors", "platforms", "categories", "countries", "sectors")
SCALAR_FIELDS = (
    "title", "summary", "published_at", "severity_label", "severity_score", "severity_origin",
    "exploited", "exploited_since", "exploit_probability",
)
# Changes to these never count as "Updated".
SILENT_FIELDS = ("source_updated_at",)
# Keys in `extra` that are bookkeeping, not news: stored, but a change is not an "Updated" badge.
SILENT_EXTRA_KEYS = frozenset({
    "nvd_status", "msrc_release", "msrc_severity", "msrc_counts", "redhat_fix_available", "redhat_severity",
    "msrc_exploited",
    "ghsa_severity", "ghsa_packages", "cisco_severity", "ubuntu_fix_available", "cert_eu_advisory", "attack_techniques",
})

# Who may overwrite the title and the summary. A source replaces the text only
# when it outranks the source that supplied it, or when it supplied it itself.
# Equal ranks never overwrite each other, so two vendors can never ping-pong.
TEXT_PRIORITY = {
    "cisa_kev": 5,
    "msrc": 4,
    "redhat": 4,
    "cisco": 4,
    "cve_program": 3,
    "nvd": 2,
    "bleepingcomputer": 1,
    "thehackernews": 1,
    "ncsc": 1,
    "cisa_news": 1,
    "cisa_advisories": 1,
    "cisa_ics": 1,
}


def text_rank(source: str | None) -> int:
    if source is None:
        return -1  # rows written before migration 002: anyone may claim the text once
    return TEXT_PRIORITY.get(source, 0)


def writer_of(item: Item) -> str | None:
    """The collector that produced this item: the first source reference."""
    return item.sources[0].source if item.sources else None


def connect(dsn: str | None = None) -> psycopg.Connection:
    dsn = dsn or os.environ.get("DATABASE_URL")
    if not dsn:
        raise RuntimeError("DATABASE_URL is not set")
    return psycopg.connect(dsn, row_factory=dict_row)


# ---------------------------------------------------------------------------
# Upsert
# ---------------------------------------------------------------------------

REVIVED_NOTE = "exploited: no → yes (back from the archive)"

# Enrichment that is not news: a CVE's FIRST EPSS score (and EPSS joining its sources) is stored
# silently. Before 2026-11-24 it was a visible change, so the first import's EPSS pass put
# ~61,000 old CVEs into the feed window as if they were new; notes made only of these parts
# still exist on those rows, and the export ignores them (`is_minor_note`).
SILENT_SOURCES = frozenset({"epss"})
_MINOR_NOTE_PART = re.compile(r"EPSS \d+ %|source added: epss")
_EPSS_MOVE_PART = re.compile(r"EPSS (\d+) % → (\d+) %")

# EPSS moves (2026-11-26, design decision): a daily 1-point move made ~11,000 OLD CVEs "Updated"
# news every day (index 52.5k -> 61.9k cards). A move is news only when the chance rises by
# EPSS_NEWS_RISE points or more, or crosses one of EPSS_NEWS_LINES (either way).
EPSS_NEWS_RISE = 10
EPSS_NEWS_LINES = (10, 50)
# Smaller than this, a new score is not stored at all: the page shows whole percents, and every
# stored move makes the next publish re-read the row from Neon (~61,000 rows a day before).
EPSS_MIN_MOVE = 0.005


def epss_move_is_news(old_pct: int, new_pct: int) -> bool:
    if new_pct - old_pct >= EPSS_NEWS_RISE:
        return True
    return any((old_pct < line) != (new_pct < line) for line in EPSS_NEWS_LINES)


def _minor_epss_move(part: str) -> bool:
    m = _EPSS_MOVE_PART.fullmatch(part)
    return bool(m) and not epss_move_is_news(int(m.group(1)), int(m.group(2)))

# Enrichment-only sources (Stage 2): their first run linked ~11,000 OLD CVEs, writing notes such as
# "source added: ghsa; identifiers added: GHSA-…; products added: …". Such a link-only note is not
# news either. It counts as minor only when it carries one of these "source added" parts, so a later
# "products added" from NVD alone stays visible; a severity, exploited or text part always does.
ENRICHMENT_SOURCES = frozenset({"ghsa", "ubuntu", "cisco", "cert_eu"})
_ENRICHMENT_SOURCE_PART = re.compile(r"source added: (?:%s)" % "|".join(sorted(ENRICHMENT_SOURCES)))
_LINK_ONLY_PART = re.compile(r"(?:identifiers|products|vendors|platforms) added: .*")
# NVD bookkeeping (1.1): NVD's analysis arriving days after the CVE Program record ("source added: nvd",
# product lists, weakness ids, its own score vector, references). 2,877 cards were "Updated" only by
# these on 2026-12-01 and filled the top of the feed; a severity NVD gives stays visible ("severity ...").
_BOOKKEEPING_PART = re.compile(
    r"source added: nvd|(?:cpe_vendors|cpe_products|cwes|cve_references|cve_assigner|nvd_cvss_vector|"
    r"nvd_cvss_version|cvss_vector|cvss_version|kev_references|kev_forensic_triage) (?:added|changed)")


def visible_note(note: str | None, exploited: bool) -> str | None:
    """The note as published: None when it is only enrichment (is_minor_note); on an exploited flaw
    without its EPSS moves, which were news before 2026-12 (1.1) and say nothing once it is exploited."""
    if not note:
        return None
    if exploited:
        parts = [p.strip() for p in note.split(";") if p.strip() and not _EPSS_MOVE_PART.fullmatch(p.strip())]
        note = "; ".join(parts) or None
    return None if note is None or is_minor_note(note) else note


def is_minor_note(note: str | None) -> bool:
    """True when a change note holds only enrichment parts: a first EPSS score / EPSS source added,
    an enrichment source (ENRICHMENT_SOURCES) joining with only identifier/product/vendor/platform
    links, or NVD bookkeeping (_BOOKKEEPING_PART), possibly with such links."""
    parts = [p.strip() for p in (note or "").split(";") if p.strip()]
    if not parts:
        return False
    if all(_MINOR_NOTE_PART.fullmatch(p) or _minor_epss_move(p) for p in parts):
        return True
    return any(_ENRICHMENT_SOURCE_PART.fullmatch(p) or _BOOKKEEPING_PART.fullmatch(p) for p in parts) and all(
        _MINOR_NOTE_PART.fullmatch(p) or _minor_epss_move(p) or _ENRICHMENT_SOURCE_PART.fullmatch(p)
        or _BOOKKEEPING_PART.fullmatch(p) or _LINK_ONLY_PART.fullmatch(p)
        for p in parts
    )


# ---------------------------------------------------------------------------
# Traffic estimate (issue #17): Neon Free allows 5 GB of data out a month and
# reports it only in its console, so every query that brings rows back counts
# their approximate size here. threatlens.run stores the totals per run.
# ---------------------------------------------------------------------------

traffic: dict[str, int] = {"read_bytes": 0, "rows_written": 0}


def reset_traffic() -> None:
    traffic.update(read_bytes=0, rows_written=0)


def _wire_size(v: Any) -> int:
    if v is None:
        return 0
    if isinstance(v, (bytes, str)):
        return len(v.encode() if isinstance(v, str) else v)
    if isinstance(v, (list, tuple)):
        return 2 + sum(_wire_size(x) + 1 for x in v)
    if isinstance(v, dict):
        return len(json.dumps(v, default=str))
    return len(str(v))


def count_read(rows: Iterable[Any]) -> None:
    """Add the approximate wire size of rows a query returned (values + ~5 bytes per field)."""
    total = 0
    for r in rows:
        values = r.values() if isinstance(r, dict) else r
        total += sum(_wire_size(v) + 5 for v in values)
    traffic["read_bytes"] += total


@dataclass
class UpsertResult:
    added: int = 0
    updated: int = 0      # a real change: last_changed_at moved
    unchanged: int = 0    # fetched again, nothing differed
    not_found: int = 0    # insert_new=False and the item is not stored: dropped
    retired: int = 0      # removed by retention and not exploited: ignored (its archived copy stays as it is)
    revived: int = 0      # removed by retention, now exploited: stored again (the export merges the archive)
    notes: list[str] = field(default_factory=list)


def _row_to_item(row: dict[str, Any]) -> Item:
    data = dict(row)
    data["severity_score"] = float(row["severity_score"]) if row["severity_score"] is not None else None
    data["exploit_probability"] = float(row["exploit_probability"]) if row["exploit_probability"] is not None else None
    data["sources"] = [SourceRef(**s) for s in row["sources"]]
    for k in ("first_seen_at", "last_changed_at", "change_note", "title_source", "summary_source", "updated_at"):
        data.pop(k, None)
    return Item(**data)


def _merge_sources(old: list[SourceRef], new: list[SourceRef]) -> tuple[list[SourceRef], list[str]]:
    """Union by (source, url); a newer fetched_at refreshes silently; a new source is a change."""
    by_key = {(s.source, s.url): s for s in old}
    notes: list[str] = []
    for s in new:
        k = (s.source, s.url)
        if k in by_key:
            if s.fetched_at > by_key[k].fetched_at:
                by_key[k] = s
        else:
            by_key[k] = s
            if s.source not in {o.source for o in old} and s.source not in SILENT_SOURCES:
                notes.append(f"source added: {s.source}")
    return list(by_key.values()), notes


def merge(
    old: Item, new: Item, *, title_source: str | None = None, summary_source: str | None = None,
) -> tuple[Item, list[str], dict[str, str | None]]:
    """Return the merged item, the list of real changes (empty = nothing changed),
    and the text suppliers after the merge ({"title_source", "summary_source"})."""
    data = old.model_dump()
    notes: list[str] = []
    suppliers = {"title_source": title_source, "summary_source": summary_source}
    writer = writer_of(new)

    # type: "exploited vulnerability" outranks "vulnerability"; otherwise the first wins
    if new.type != old.type and (old.type, new.type) == (ItemType.VULNERABILITY, ItemType.EXPLOITED_VULNERABILITY):
        data["type"] = new.type
        notes.append("now an exploited vulnerability")

    # severity: vendor outranks nvd (proposal rule 1); never overwrite with None
    if new.severity_score is not None and new.severity_label.value != "unrated":
        old_rank = {SeverityOrigin.VENDOR: 2, SeverityOrigin.NVD: 1, SeverityOrigin.ESTIMATED: 0, None: -1}
        if old_rank[new.severity_origin] >= old_rank[old.severity_origin]:
            if (new.severity_score, new.severity_label, new.severity_origin) != (
                old.severity_score, old.severity_label, old.severity_origin
            ):
                src = new.severity_origin.value if new.severity_origin else "source"
                was = f"{old.severity_score}" if old.severity_score is not None else "unrated"
                notes.append(f"severity {was} → {new.severity_score} ({src})")
                data["severity_score"] = new.severity_score
                data["severity_label"] = new.severity_label
                data["severity_origin"] = new.severity_origin

    # exploited: once yes, stays yes
    if new.exploited and not old.exploited:
        data["exploited"] = True
        notes.append("exploited: no → yes")
    if new.exploited_since is not None and new.exploited_since != old.exploited_since:
        data["exploited_since"] = new.exploited_since
        if old.exploited_since is None and "exploited: no → yes" not in notes:
            notes.append(f"exploited since {new.exploited_since.isoformat()}")

    # EPSS: a daily number. A move under EPSS_MIN_MOVE is not stored; a stored move is news only
    # when epss_move_is_news (a big rise, or crossing 10 % / 50 %); a first score is silent.
    if new.exploit_probability is not None and (
            old.exploit_probability is None or abs(new.exploit_probability - old.exploit_probability) >= EPSS_MIN_MOVE):
        data["exploit_probability"] = new.exploit_probability
        old_pct = round((old.exploit_probability or 0) * 100)
        new_pct = round(new.exploit_probability * 100)
        # once a flaw is known to be exploited, a predicted chance of exploitation tells a reader nothing new
        exploited = old.exploited or new.exploited
        if (old.exploit_probability is not None and new_pct != old_pct and epss_move_is_news(old_pct, new_pct)
                and not exploited):
            notes.append(f"EPSS {old_pct} % → {new_pct} %")

    # title and summary: text precedence (TEXT_PRIORITY); an empty old value is free to claim
    for f in ("title", "summary"):
        nv, ov = getattr(new, f), getattr(old, f)
        if nv in (None, "") or nv == ov:
            continue
        current = suppliers[f"{f}_source"]
        # a title that is only the item's own id ("CVE-2026-8863", written while the record had
        # no description yet) is as good as empty: any source with real text may replace it
        placeholder = f == "title" and ov.strip().upper() in {i.upper() for i in old.identifiers}
        if ov == "" or placeholder or writer == current or text_rank(writer) > text_rank(current):
            data[f] = nv
            suppliers[f"{f}_source"] = writer
            if f == "title":
                notes.append("title changed")
            else:
                notes.append("summary added" if ov == "" else "summary changed")
    # published_at: the earliest date any source reports; moving it earlier is a silent correction
    if new.published_at < old.published_at:
        data["published_at"] = new.published_at

    for f in SILENT_FIELDS:
        nv = getattr(new, f)
        if nv is not None and nv != getattr(old, f):
            data[f] = nv

    # lists: union, order kept
    for f in LIST_FIELDS:
        ov, nv = getattr(old, f), getattr(new, f)
        extra_vals = [x for x in nv if x not in ov]
        if extra_vals:
            data[f] = ov + extra_vals
            notes.append(f"{f} added: {', '.join(extra_vals[:3])}" + (" …" if len(extra_vals) > 3 else ""))

    merged_sources, source_notes = _merge_sources(old.sources, new.sources)
    data["sources"] = [s.model_dump() for s in merged_sources]
    notes.extend(source_notes)

    # extra: shallow merge; a new or changed key is a change
    merged_extra = dict(old.extra)
    for k, v in new.extra.items():
        if merged_extra.get(k) != v:
            merged_extra[k] = v
            if k not in SILENT_EXTRA_KEYS:
                notes.append(f"{k} {'added' if k not in old.extra else 'changed'}")
    data["extra"] = merged_extra

    return Item(**data), notes, suppliers


def _item_params(item: Item) -> dict[str, Any]:
    p = item.model_dump(mode="json")
    # keep real datetimes for psycopg; model_dump(mode="json") turned them into strings
    p["published_at"] = item.published_at
    p["source_updated_at"] = item.source_updated_at
    p["exploited_since"] = item.exploited_since
    p["sources"] = Jsonb(p["sources"])
    p["extra"] = Jsonb(p["extra"])
    return p


_INSERT = """
INSERT INTO items (id, type, title, summary, identifiers, published_at, source_updated_at,
  severity_label, severity_score, severity_origin, exploited, exploited_since, exploit_probability,
  products, vendors, platforms, categories, countries, sectors, sources, extra,
  first_seen_at, last_changed_at, change_note, title_source, summary_source, updated_at)
VALUES (%(id)s, %(type)s, %(title)s, %(summary)s, %(identifiers)s, %(published_at)s, %(source_updated_at)s,
  %(severity_label)s, %(severity_score)s, %(severity_origin)s, %(exploited)s, %(exploited_since)s, %(exploit_probability)s,
  %(products)s, %(vendors)s, %(platforms)s, %(categories)s, %(countries)s, %(sectors)s, %(sources)s, %(extra)s,
  %(now)s, %(now)s, %(note)s, %(title_source)s, %(summary_source)s, %(now)s)
"""

_UPDATE = """
UPDATE items SET type=%(type)s, title=%(title)s, summary=%(summary)s, identifiers=%(identifiers)s,
  published_at=%(published_at)s, source_updated_at=%(source_updated_at)s,
  severity_label=%(severity_label)s, severity_score=%(severity_score)s, severity_origin=%(severity_origin)s,
  exploited=%(exploited)s, exploited_since=%(exploited_since)s, exploit_probability=%(exploit_probability)s,
  products=%(products)s, vendors=%(vendors)s, platforms=%(platforms)s, categories=%(categories)s,
  countries=%(countries)s, sectors=%(sectors)s, sources=%(sources)s, extra=%(extra)s,
  title_source=%(title_source)s, summary_source=%(summary_source)s, updated_at=%(now)s,
  last_changed_at = CASE WHEN %(changed)s THEN %(now)s ELSE last_changed_at END,
  change_note     = CASE WHEN %(changed)s THEN %(note)s ELSE change_note END
WHERE id = %(id)s
"""


def upsert_items(
    conn: psycopg.Connection, items: Iterable[Item], *, now: datetime | None = None, batch_size: int = 500,
    insert_new: bool = True,
) -> UpsertResult:
    """Insert new items, merge existing ones. Commits once at the end.

    `insert_new=False` is for enrichment-only sources (EPSS): an item that is
    not stored yet is dropped and counted in `not_found`, never inserted.

    Works in batches: one SELECT ... FOR UPDATE per batch, then one batched
    INSERT and one batched UPDATE, so a 50,000-item first run costs a few
    hundred round trips instead of a hundred thousand. The same id appearing
    twice in the input is merged in order, as if upserted one after the other.
    Counts are per distinct id.
    """
    now = now or datetime.now(timezone.utc)
    result = UpsertResult()
    batch: list[Item] = []
    with conn.cursor() as cur:
        for item in items:
            batch.append(item)
            if len(batch) >= batch_size:
                _upsert_batch(cur, batch, now, result, insert_new)
                batch = []
        if batch:
            _upsert_batch(cur, batch, now, result, insert_new)
    conn.commit()
    return result


def _upsert_batch(
    cur: psycopg.Cursor, batch: list[Item], now: datetime, result: UpsertResult, insert_new: bool = True,
) -> None:
    batch = [tagging.with_standard_vendors(i) for i in batch]  # before comparing with what is stored; tags come after
    ids = list(dict.fromkeys(i.id for i in batch))
    cur.execute("SELECT * FROM items WHERE id = ANY(%s) FOR UPDATE", (ids,))
    fetched = cur.fetchall()
    count_read(fetched)
    rows = {r["id"]: r for r in fetched}
    retired: set[str] = set()
    missing = [i for i in ids if i not in rows]
    if missing:
        cur.execute("SELECT id FROM retired_items WHERE id = ANY(%s)", (missing,))
        retired = {r["id"] for r in cur.fetchall()}

    # in-memory state per id: current item, text suppliers, accumulated notes, is_new
    state: dict[str, tuple[Item, dict[str, str | None], list[str], bool]] = {}
    for item in batch:
        if item.id in state:
            cur_item, suppliers, notes, is_new = state[item.id]
            merged, new_notes, suppliers = merge(cur_item, item, **suppliers)
            state[item.id] = (merged, suppliers, notes + new_notes, is_new)
        elif item.id in rows:
            row = rows[item.id]
            merged, new_notes, suppliers = merge(
                _row_to_item(row), item, title_source=row["title_source"], summary_source=row["summary_source"],
            )
            state[item.id] = (merged, suppliers, new_notes, False)
        elif not insert_new:
            result.not_found += 1
        elif item.id in retired and not item.exploited:
            # retention removed it after archiving; a non-exploited update would re-create a thin copy
            result.retired += 1
        else:
            writer = writer_of(item)
            suppliers = {"title_source": writer if item.title else None,
                         "summary_source": writer if item.summary else None}
            state[item.id] = (item, suppliers, [], True)

    inserts: list[dict[str, Any]] = []
    updates: list[dict[str, Any]] = []
    for id_, (item, suppliers, notes, is_new) in state.items():
        item = tagging.apply(item)  # tags from everything every source has given; silent, never a "change"
        if is_new:
            # a revived item is a visible change (an old CVE newly exploited must show in the feed)
            note = REVIVED_NOTE if id_ in retired else None
            inserts.append({**_item_params(item), **suppliers, "now": now, "note": note})
            if id_ in retired:
                result.revived += 1
                result.notes.append(f"{id_}: revived from the archive (now exploited)")
            else:
                result.added += 1
            continue
        changed = bool(notes)
        note = "; ".join(notes) if changed else None
        if changed or item != _row_to_item(rows[id_]):
            updates.append({**_item_params(item), **suppliers, "now": now, "changed": changed, "note": note})
        if changed:
            result.updated += 1
            result.notes.append(f"{id_}: {note}")
        else:
            result.unchanged += 1
    traffic["rows_written"] += len(inserts) + len(updates)
    if inserts:
        cur.executemany(_INSERT, inserts)
    if updates:
        cur.executemany(_UPDATE, updates)


# ---------------------------------------------------------------------------
# Lifecycle changes no single record carries (Stage 2 step 8)
# ---------------------------------------------------------------------------

REJECTED = "REJECTED"


def mark_rejected(conn: psycopg.Connection, ids: Iterable[str], *, now: datetime, by: str) -> list[str]:
    """Stored items whose CVE record is now REJECTED: flag extra.cve_state (the export hides them)
    and note it as a visible change. Items already flagged, and ids not stored, are left alone."""
    ids = sorted(set(ids))
    if not ids:
        return []
    note = "rejected by the CVE Program" if by == "cve_program" else f"rejected ({by})"
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE items SET extra = extra || jsonb_build_object('cve_state', %s::text, 'rejected_by', %s::text),
                      change_note = %s, last_changed_at = %s, updated_at = %s
               WHERE id = ANY(%s) AND coalesce(extra->>'cve_state', '') <> %s RETURNING id""",
            (REJECTED, by, note, now, now, ids, REJECTED))
        return sorted(r["id"] if isinstance(r, dict) else r[0] for r in cur.fetchall())


def stored_rejected(conn: psycopg.Connection) -> set[str]:
    """Ids flagged REJECTED (a handful): the CVE Program collector un-flags one that is published again."""
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM items WHERE extra->>'cve_state' = %s", (REJECTED,))
        return {r["id"] if isinstance(r, dict) else r[0] for r in cur.fetchall()}


def unmark_rejected(conn: psycopg.Connection, ids: Iterable[str], *, now: datetime) -> list[str]:
    ids = sorted(set(ids))
    if not ids:
        return []
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE items SET extra = extra - 'cve_state' - 'rejected_by', change_note = %s,
                      last_changed_at = %s, updated_at = %s
               WHERE id = ANY(%s) AND extra->>'cve_state' = %s RETURNING id""",
            ("published again by the CVE Program (no longer rejected)", now, now, ids, REJECTED))
        return sorted(r["id"] if isinstance(r, dict) else r[0] for r in cur.fetchall())


def stored_kev_ids(conn: psycopg.Connection) -> set[str]:
    """Items CISA KEV marked exploited (KEV is among their sources)."""
    with conn.cursor() as cur:
        cur.execute("""SELECT id FROM items WHERE exploited AND sources @> '[{"source": "cisa_kev"}]'::jsonb""")
        return {r["id"] if isinstance(r, dict) else r[0] for r in cur.fetchall()}


def mark_kev_removed(conn: psycopg.Connection, ids: Iterable[str], *, now: datetime) -> list[str]:
    """CISA removed these CVEs from KEV: no longer exploited, unless Microsoft says so too
    (extra.msrc_exploited). A visible change; extra.kev_removed keeps the date."""
    ids = sorted(set(ids))
    if not ids:
        return []
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE items SET exploited = false, exploited_since = NULL,
                      type = CASE WHEN type = 'exploited_vulnerability' THEN 'vulnerability'::item_type ELSE type END,
                      extra = extra || jsonb_build_object('kev_removed', %s::text),
                      change_note = %s, last_changed_at = %s, updated_at = %s
               WHERE id = ANY(%s) AND exploited AND coalesce((extra->>'msrc_exploited')::boolean, false) = false
               RETURNING id""",
            (now.date().isoformat(), "removed from CISA KEV: no longer listed as exploited", now, now, ids))
        return sorted(r["id"] if isinstance(r, dict) else r[0] for r in cur.fetchall())


# ---------------------------------------------------------------------------
# Source state (watermarks)
# ---------------------------------------------------------------------------

def stored_exploit_probabilities(conn: psycopg.Connection) -> dict[str, float | None]:
    """{item id: stored EPSS} for every CVE item. EPSS uses it to skip unknown and unchanged CVEs
    before touching the items table (about 200,000 small rows; a few MB in memory)."""
    with conn.cursor() as cur:
        cur.execute("SELECT id, exploit_probability FROM items WHERE id LIKE 'cve:%%'")
        fetched = cur.fetchall()
        count_read(fetched)
        return {r["id"]: (float(r["exploit_probability"]) if r["exploit_probability"] is not None else None)
                for r in fetched}


@dataclass(frozen=True)
class Stored:
    exploited: bool
    has_source: bool   # the item already lists the asking source
    unrated: bool = False  # no severity score stored yet


def lookup(conn: psycopg.Connection, ids: Iterable[str], source: str) -> dict[str, Stored]:
    """For the given ids that are stored: exploited flag and whether `source` is already linked.

    Enrichment sources ask only about the ids they hold, never for whole id lists:
    Neon Free allows 5 GB of data out per month, and 200,000 ids every hour would
    use about twice that.
    """
    ids = list(dict.fromkeys(ids))
    if not ids:
        return {}
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, exploited, sources @> %s AS has_source, severity_score IS NULL AS unrated"
            " FROM items WHERE id = ANY(%s)",
            (Jsonb([{"source": source}]), ids),
        )
        fetched = cur.fetchall()
        count_read(fetched)
        return {r["id"]: Stored(r["exploited"], r["has_source"], r["unrated"]) for r in fetched}


def get_source_state(conn: psycopg.Connection, source: str) -> dict[str, Any] | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM source_state WHERE source = %s", (source,))
        return cur.fetchone()


def ensure_source(conn: psycopg.Connection, source: str, *, interval_minutes: int = 30) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO source_state (source, interval_minutes) VALUES (%s, %s)
               ON CONFLICT (source) DO UPDATE SET interval_minutes = EXCLUDED.interval_minutes""",
            (source, interval_minutes),
        )
    conn.commit()
    return get_source_state(conn, source)  # type: ignore[return-value]


def record_success(
    conn: psycopg.Connection, source: str, watermark: datetime, *,
    at: datetime | None = None, http_cache: dict[str, str | None] | None = None,
    cursor: dict[str, Any] | None = None,
) -> None:
    """Mark a successful run. `http_cache` = {"etag", "last_modified"} replaces the stored
    validators; None leaves them as they are (a 304 run keeps the old ones).
    `cursor` replaces the source's bookkeeping JSON (migration 003); None leaves it."""
    at = at or datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE source_state SET watermark=%s, last_run_at=%s, last_success_at=%s,
               last_error=NULL, consecutive_failures=0 WHERE source=%s""",
            (watermark, at, at, source),
        )
        if http_cache is not None:
            cur.execute(
                "UPDATE source_state SET http_etag=%s, http_last_modified=%s WHERE source=%s",
                (http_cache.get("etag"), http_cache.get("last_modified"), source),
            )
        if cursor is not None:
            cur.execute("UPDATE source_state SET cursor=%s WHERE source=%s", (Jsonb(cursor), source))
    conn.commit()


def record_failure(conn: psycopg.Connection, source: str, error: str, *, at: datetime | None = None) -> None:
    at = at or datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE source_state SET last_run_at=%s, last_error=%s,
               consecutive_failures = consecutive_failures + 1 WHERE source=%s""",
            (at, redact(error)[:2000], source),
        )
    conn.commit()


def is_due(state: dict[str, Any], *, now: datetime | None = None) -> bool:
    """A source is due when it never ran, or its interval has passed since the last run."""
    now = now or datetime.now(timezone.utc)
    last = state.get("last_run_at")
    if last is None:
        return True
    return (now - last).total_seconds() >= state["interval_minutes"] * 60


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

def start_run(conn: psycopg.Connection) -> int:
    with conn.cursor() as cur:
        cur.execute("INSERT INTO runs DEFAULT VALUES RETURNING id")
        run_id = cur.fetchone()["id"]
    conn.commit()
    return run_id


def finish_run(conn: psycopg.Connection, run_id: int, *, result: str, sources_run: list[str],
               added: int, updated: int, notes: dict[str, Any] | None = None) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute("SELECT pg_database_size(current_database()) AS b")
        db_bytes = cur.fetchone()["b"]
        cur.execute(
            """UPDATE runs SET finished_at=now(), result=%s, sources_run=%s, added=%s, updated=%s,
               duration_s = EXTRACT(EPOCH FROM (now() - started_at)), db_bytes=%s, notes=%s
               WHERE id=%s RETURNING *""",
            (result, sources_run, added, updated, db_bytes, Jsonb(redact_deep(notes or {})), run_id),
        )
        row = cur.fetchone()
    conn.commit()
    return row
