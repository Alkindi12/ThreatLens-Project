"""Export the feed files the page reads (issue #13).

    python -m threatlens.publish --dir site/data            # incremental when site/data holds a manifest
    python -m threatlens.publish --dir site/data --full     # rebuild everything from the database

Files (format 1, see docs/data-format.md):

    index.json            compact cards for the feed: items published, or visibly
                          changed, in the last WINDOW_DAYS days
    months/YYYY-MM.json   full items by month of publication (detail view; the archive)
    manifest.json         export cursor, per-month counts and checksums, id -> month
    status.json           latest run, each source's health, database size

Incremental: only items written since the last export (items.updated_at,
migration 004) are read from the database; they are merged into the previous
files in --dir. Neon Free allows 5 GB of data out per month; a full export
every hour would use about four times that.

Security: the files hold data only, checked against fixed models (unknown
fields refused); source links that are not http(s) are dropped. All text is
still untrusted and must be escaped by whatever displays it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import psycopg
from psycopg import sql
from pydantic import BaseModel, ConfigDict, field_validator

from . import db, feeds, textclean
from .report import history, summary
from .redact import install_logging_filter, redact

log = logging.getLogger(__name__)

FORMAT = 1
WINDOW_DAYS = 90
CARD_LIST_MAX = 3          # identifiers, vendors, products shown on a card
# No re-read overlap: the export runs after the collectors in the same workflow job, and the
# workflow's concurrency group allows one run at a time, so no write can commit with an
# updated_at at or before the cursor once the export starts. (A 5-minute overlap was tried:
# after migration 004 every row shares one updated_at, so each export re-read the whole table.)
OVERLAP = timedelta(0)
ERROR_MAX = 300
# manifest flag: index cards carry exploited_since (older index files are filled in once)
CARDS_HAVE_EXPLOITED_SINCE = "cards_have_exploited_since"
# manifest flag: titles and summaries in every file went through textclean (1.1); older files are
# cleaned once from the files themselves (no database read)
TEXT_CLEANED = "text_cleaned_v2"
_VULN_TYPES = ("vulnerability", "exploited_vulnerability")   # only flaws get the product in front of the title

_COLUMNS = (
    "id, type, title, summary, identifiers, published_at, source_updated_at, first_seen_at, last_changed_at, "
    "change_note, severity_label, severity_score, severity_origin, exploited, exploited_since, exploit_probability, "
    "products, vendors, platforms, categories, countries, sectors, sources, extra, updated_at, "
    # Stage 4: the item's AI explanation (English parts only; the assistant's own tags stay in the
    # database for the cross-check). explain bumps items.updated_at when it stores one, so an
    # incremental export picks it up without reading anything else.
    "(SELECT jsonb_build_object('body', e.body, 'model', e.model, 'created', e.created_at) "
    "FROM explanations e WHERE e.item_id = items.id) AS explanation"
)


_ALL_QUERY = sql.SQL("SELECT {} FROM items ORDER BY published_at, id").format(sql.SQL(_COLUMNS))
_SINCE_QUERY = sql.SQL("SELECT {} FROM items WHERE updated_at > %s ORDER BY published_at, id").format(sql.SQL(_COLUMNS))


# ---------------------------------------------------------------------------
# Output models: the only shapes that may be written
# ---------------------------------------------------------------------------

class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Card(_Strict):
    id: str
    type: str
    title: str
    ids: list[str]
    published: str
    changed: str
    note: str | None
    sev: str
    score: float | None
    exploited: bool
    epss: float | None
    vendors: list[str]
    products: list[str]
    platforms: list[str]
    categories: list[str]
    sources: list[str]
    month: str
    exploited_since: str | None = None   # date added to CISA KEV; left out of index.json when unknown
    fix: bool | None = None              # 1.1: a fix is known (has_fix); left out when not
    lead: str | None = None              # 1.1: one line under the title (lead_of); left out when none
    lead_ai: bool | None = None          # 1.1: true when the lead is the AI headline (the page says so)


class Link(_Strict):
    source: str
    url: str
    fetched: str

    @field_validator("url")
    @classmethod
    def _web_only(cls, v: str) -> str:
        if not v.lower().startswith(("https://", "http://")):
            raise ValueError("only http(s) links are published")
        return v


class AiExplanation(_Strict):
    """Proposal 7.2: four plain-language parts, written by an AI model, checked by threatlens.explain."""
    what_happened: str
    how_it_works: str
    who_is_affected: str
    what_to_do: str
    label: str
    model: str
    created: str
    headline: str | None = None          # 1.1 (prompt 5): a short headline; left out when there is none

    @field_validator("what_happened", "how_it_works", "who_is_affected", "what_to_do")
    @classmethod
    def _bounded(cls, v: str) -> str:
        if not 1 <= len(v) <= 1000:
            raise ValueError("explanation part length out of range")
        return v


def explanation_of(raw: Any) -> AiExplanation | None:
    """The published explanation, or None when there is none or it does not fit the model."""
    if not isinstance(raw, dict) or not isinstance(raw.get("body"), dict):
        return None
    en = raw["body"].get("en") or {}
    try:
        return AiExplanation(**{k: en.get(k) for k in ("what_happened", "how_it_works", "who_is_affected",
                                                      "what_to_do")},
                             label=str(raw["body"].get("label") or "AI-generated summary"),
                             model=str(raw.get("model") or ""), created=_iso_any(raw.get("created")),
                             headline=clean_headline(raw["body"].get("headline")))
    except (ValueError, TypeError):
        log.warning("publish: dropped an explanation that does not fit the published shape")
        return None


def _iso_any(v: Any) -> str:
    """A timestamp from jsonb (text like 2026-11-26T10:30:00.1+00:00) in the files' own form (...Z)."""
    if isinstance(v, str):
        try:
            v = datetime.fromisoformat(v)
        except ValueError:
            return ""
    if isinstance(v, datetime):
        return _iso(v if v.tzinfo else v.replace(tzinfo=timezone.utc)) or ""
    return ""


class FullItem(Card):
    summary: str
    all_ids: list[str]
    all_vendors: list[str]
    all_products: list[str]
    countries: list[str]
    sectors: list[str]
    origin: str | None
    first_seen: str
    links: list[Link]
    extra: dict[str, Any]
    explanation: AiExplanation | None = None   # Stage 4; left out of the file when there is none


def _iso(v: datetime | date | None) -> str | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return v.isoformat()


def month_of(published: datetime) -> str:
    return published.astimezone(timezone.utc).strftime("%Y-%m")


LEAD_MAX = 160
_FIRST_SENTENCE = re.compile(r"^(.+?[a-z0-9)\]'\"’”]\s?[.!?])(?:\s+[A-Z]|$)")   # "providers . The" (HIBP) too


def clean_headline(value: Any) -> str | None:
    """A stored AI headline as published: the explain checks again (older rows, a hand-edited row)."""
    from .explain import clean_headline as check
    return check(value)


def lead_of(item_type: str, summary: str, explanation: "AiExplanation | dict[str, Any] | None") -> tuple[str | None, bool]:
    """(lead, made by AI): the AI headline when there is one; for news and breaches, the first
    sentence of the source's own excerpt. Others get none (the index stays small)."""
    ai = explanation.headline if isinstance(explanation, AiExplanation) else (
        clean_headline(explanation.get("headline")) if isinstance(explanation, dict) else None)
    if ai:
        return ai, True
    if item_type in ("news", "breach") and summary:
        m = _FIRST_SENTENCE.match(summary)
        text = re.sub(r"\s+([.!?,;:])", r"\1", (m.group(1) if m else summary).strip())
        if len(text) > LEAD_MAX:
            text = text[:LEAD_MAX].rsplit(" ", 1)[0].rstrip(" ,;:.") + " …"
        return text or None, False
    return None, False


_MICROSOFT = re.compile(r"microsoft", re.I)


def has_fix(item_type: str, extra: dict[str, Any] | None, vendors: list[str] | None = None) -> bool:
    """A fix is known: a vendor advisory or patch item, Microsoft's monthly release for Microsoft's
    own flaws, a Red Hat or Ubuntu fix, or a GitHub advisory package with a fixed version.

    Microsoft also lists other vendors' flaws that it ships (Chromium in Edge, packages in Azure
    Linux); its release fixes Microsoft's product, not Chrome or Firefox, so it does not count then
    (1,990 cards in Oct-Dec 2026). Red Hat and Ubuntu fixes do count: they are fixed packages of the
    same software for their users."""
    extra = extra or {}
    if item_type == "patch":
        return True
    if extra.get("msrc_release"):
        owners = [*(vendors or []), str(extra.get("cve_assigner") or "")]
        if any(_MICROSOFT.search(v) for v in owners if isinstance(v, str)):
            return True
    if extra.get("redhat_fix_available") is True or extra.get("ubuntu_fix_available") is True:
        return True
    pkgs = extra.get("ghsa_packages")
    return isinstance(pkgs, list) and any(isinstance(p, dict) and p.get("fixed") for p in pkgs)


def to_full(row: dict[str, Any]) -> FullItem:
    links = []
    for s in row["sources"] or []:
        try:
            links.append(Link(source=str(s.get("source", "")), url=str(s.get("url", "")), fetched=str(s.get("fetched_at", ""))))
        except ValueError:
            log.warning("publish: dropped a non-web link on %s", row["id"])
    names = list(dict.fromkeys(link.source for link in links))
    score = row["severity_score"]
    epss = row["exploit_probability"]
    title, summary = textclean.clean_item(row["title"], row["summary"] or "", row["identifiers"],
                                          row["vendors"], row["products"]) if row["type"] in _VULN_TYPES \
        else textclean.clean_item(row["title"], row["summary"] or "", row["identifiers"])
    return FullItem(
        id=row["id"], type=str(row["type"]), title=title,
        ids=list(row["identifiers"])[:CARD_LIST_MAX],
        published=_iso(row["published_at"]), changed=_iso(row["last_changed_at"]),
        # a note that is only a first EPSS score is enrichment, not news: no "Updated" badge either
        note=db.visible_note(row["change_note"], bool(row["exploited"])),
        sev=str(row["severity_label"]), score=float(score) if score is not None else None,
        exploited=bool(row["exploited"]), epss=float(epss) if epss is not None else None,
        vendors=list(row["vendors"])[:CARD_LIST_MAX], products=list(row["products"])[:CARD_LIST_MAX],
        platforms=list(row["platforms"]), categories=list(row["categories"]), sources=names,
        month=month_of(row["published_at"]),
        summary=summary, all_ids=list(row["identifiers"]),
        all_vendors=list(row["vendors"]), all_products=list(row["products"]),
        countries=list(row["countries"]), sectors=list(row["sectors"]),
        origin=str(row["severity_origin"]) if row["severity_origin"] is not None else None,
        exploited_since=_iso(row["exploited_since"]), first_seen=_iso(row["first_seen_at"]),
        links=links, extra=dict(row["extra"] or {}), explanation=explanation_of(row.get("explanation")),
        fix=has_fix(str(row["type"]), row["extra"], list(row["vendors"])) or None,
        **_lead_fields(str(row["type"]), summary, explanation_of(row.get("explanation"))),
    )


def _lead_fields(item_type: str, summary: str, explanation: Any) -> dict[str, Any]:
    lead, ai = lead_of(item_type, summary, explanation)
    return {"lead": lead, "lead_ai": True if lead and ai else None}


def full_dict(full: FullItem) -> dict[str, Any]:
    """A FullItem as written to a month file: no "explanation" or "fix" key when there is none."""
    leave_out = {k for k in ("explanation", "fix", "lead", "lead_ai") if getattr(full, k) is None}
    return full.model_dump(exclude=leave_out or None)


def card_of(full: FullItem) -> Card:
    return Card(**{k: getattr(full, k) for k in Card.model_fields})


def is_rejected(extra: dict[str, Any] | None) -> bool:
    """A CVE the CVE Program (or NVD) rejected: kept in the month archive, never in the feed (step 8)."""
    return bool(extra) and extra.get("cve_state") == db.REJECTED


def card_dict(card: Card) -> dict[str, Any]:
    """A card as written to index.json. `exploited_since` is left out when unknown: almost no
    item has one, and a null on every card would add about 3 MB to the index."""
    d = card.model_dump()
    for k in ("exploited_since", "fix", "lead", "lead_ai"):
        if d[k] is None:
            del d[k]
    return d


def backfill_exploited_since(site: "Site", cards: dict[str, dict[str, Any]]) -> int:
    """Index files written before cards carried `exploited_since`: copy it from the month files
    (local files only, no database read). Run once; the manifest then records it as done."""
    by_month: dict[str, list[dict[str, Any]]] = {}
    for c in cards.values():
        if c.get("exploited") is True and "exploited_since" not in c and isinstance(c.get("month"), str):
            by_month.setdefault(c["month"], []).append(c)
    filled = 0
    for month, todo in by_month.items():
        items = site.month_items(month)
        for c in todo:
            since = (items.get(c["id"]) or {}).get("exploited_since")
            if since is not None:
                c["exploited_since"] = since
                filled += 1
    return filled


def clean_files_text(site: "Site", months_meta: dict[str, Any], cards: dict[str, dict[str, Any]]) -> int:
    """Files written before 1.1: clean every title and summary (textclean) in the month files,
    and the titles on the index cards; mark items with a known fix (has_fix) in both; month-file
    notes as published now (db.visible_note; index notes are redone on every export). Files only, no database read; run once (manifest flag).
    Returns how many items changed."""
    changed = 0
    for month in sorted(months_meta):
        items = site.month_items(month)
        touched = False
        for it in items.values():
            lead = _lead_fields(it.get("type", ""), textclean.display_summary(it.get("summary", ""), it.get("title", "")),
                                it.get("explanation"))
            if any(it.get(k) != v for k, v in lead.items()):
                for k, v in lead.items():
                    if v is None:
                        it.pop(k, None)
                    else:
                        it[k] = v
                touched = True
                if it["id"] in cards:
                    for k, v in lead.items():
                        if v is None:
                            cards[it["id"]].pop(k, None)
                        else:
                            cards[it["id"]][k] = v
            fix = has_fix(it.get("type", ""), it.get("extra"), it.get("all_vendors")) or None
            if it.get("fix") != fix:
                if fix:
                    it["fix"] = True
                else:
                    it.pop("fix", None)
                touched = True
                if it["id"] in cards:
                    if fix:
                        cards[it["id"]]["fix"] = True
                    else:
                        cards[it["id"]].pop("fix", None)
            note = db.visible_note(it.get("note"), it.get("exploited") is True)
            if note != it.get("note"):
                it["note"] = note
                touched = True
                changed += 1
            names = (it.get("all_vendors", []), it.get("all_products", [])) if it.get("type") in _VULN_TYPES else ((), ())
            title, summary = textclean.clean_item(it.get("title", ""), it.get("summary", ""), it.get("all_ids", []), *names)
            if (title, summary) != (it.get("title"), it.get("summary")):
                it["title"], it["summary"] = title, summary
                touched = True
                changed += 1
                if it["id"] in cards:
                    cards[it["id"]]["title"] = title
        if touched:
            months_meta[month] = site.write_month(month, items.values())
    return changed


def in_window(card: Card, now: datetime) -> bool:
    """Exploited (any age: the whole known-exploited list stays in the feed, as retention keeps it
    in the database), published in the window, or visibly changed in it."""
    if card.exploited:
        return True
    start = now - timedelta(days=WINDOW_DAYS)
    published = datetime.fromisoformat(card.published.replace("Z", "+00:00"))
    changed = datetime.fromisoformat(card.changed.replace("Z", "+00:00"))
    # a note made only of enrichment (a first EPSS score) is not a visible change (db.is_minor_note)
    return published >= start or (card.note is not None and changed >= start and not db.is_minor_note(card.note))


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def _dump(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=False).encode("utf-8")


def write_atomic(path: Path, data: bytes) -> None:
    """Write to a temporary file next to `path`, then rename: a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o644)  # mkstemp creates 0600; these are public data files, readable like any other
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _read_json(path: Path) -> Any:
    return json.loads(path.read_bytes()) if path.exists() else None


class Site:
    """The files in one directory."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def month_path(self, month: str) -> Path:
        return self.root / "months" / f"{month}.json"

    def manifest(self) -> dict[str, Any] | None:
        m = _read_json(self.root / "manifest.json")
        return m if isinstance(m, dict) and m.get("format") == FORMAT else None

    def month_items(self, month: str) -> dict[str, dict[str, Any]]:
        doc = _read_json(self.month_path(month))
        return {i["id"]: i for i in doc["items"]} if doc else {}

    def write_month(self, month: str, items: Iterable[dict[str, Any]]) -> dict[str, Any]:
        rows = sorted(items, key=lambda i: i["id"])
        data = _dump({"format": FORMAT, "month": month, "count": len(rows), "items": rows})
        write_atomic(self.month_path(month), data)
        return {"count": len(rows), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def index_cards(self) -> dict[str, dict[str, Any]]:
        doc = _read_json(self.root / "index.json")
        return {c["id"]: c for c in doc["items"]} if doc else {}

    def write_index(self, cards: Iterable[dict[str, Any]], now: datetime) -> dict[str, Any]:
        rows = sorted(cards, key=lambda c: (c["changed"], c["id"]), reverse=True)
        data = _dump({"format": FORMAT, "generated": _iso(now), "window_days": WINDOW_DAYS,
                      "count": len(rows), "items": rows})
        write_atomic(self.root / "index.json", data)
        feeds.write(self.root, rows, now)   # RSS + JSON feeds from the same cards (Stage 5)
        return {"count": len(rows), "bytes": len(data)}


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------

def _rows(conn: psycopg.Connection, since: datetime | None) -> Iterable[dict[str, Any]]:
    """Items written since `since` (None = all), by publication time, streamed with a server-side cursor."""
    query = _SINCE_QUERY if since else _ALL_QUERY
    with conn.cursor(name="threatlens_publish") as cur:
        cur.itersize = 2000
        cur.execute(query, (since,) if since else ())
        yield from cur


def _ts(v: str) -> datetime:
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def _union(*lists: list[Any]) -> list[Any]:
    return list(dict.fromkeys(x for lst in lists for x in lst))


def merge_archived(archived: dict[str, Any], fresh: dict[str, Any]) -> dict[str, Any]:
    """A revived item (retention removed it, then it became exploited) is stored again with only
    what its newest source sent. Keep everything the archived copy knew; the fresh copy wins
    where it has a value. Returns a FullItem dict."""
    out = dict(fresh)
    out["first_seen"] = min(archived["first_seen"], fresh["first_seen"], key=_ts)
    for k in ("all_ids", "all_vendors", "all_products", "countries", "sectors", "platforms", "categories"):
        out[k] = _union(fresh.get(k, []), archived.get(k, []))
    out["ids"] = out["all_ids"][:CARD_LIST_MAX]
    out["vendors"] = out["all_vendors"][:CARD_LIST_MAX]
    out["products"] = out["all_products"][:CARD_LIST_MAX]
    if not fresh.get("summary"):
        out["summary"] = archived.get("summary", "")
    if fresh.get("sev") == "unrated" and archived.get("sev") not in (None, "unrated"):
        out["sev"], out["score"], out["origin"] = archived["sev"], archived.get("score"), archived.get("origin")
    for k in ("epss", "exploited_since"):
        if out.get(k) is None:
            out[k] = archived.get(k)
    seen = {(lk["source"], lk["url"]) for lk in fresh.get("links", [])}
    out["links"] = list(fresh.get("links", [])) + [lk for lk in archived.get("links", [])
                                                   if (lk["source"], lk["url"]) not in seen]
    out["sources"] = _union([lk["source"] for lk in out["links"]])
    out["extra"] = {**archived.get("extra", {}), **fresh.get("extra", {})}
    if not out.get("explanation") and archived.get("explanation"):
        out["explanation"] = archived["explanation"]
    return full_dict(FullItem(**out))


def _retired_ids(conn: psycopg.Connection) -> tuple[set[str], set[str]]:
    """(retired and gone, retired but stored again = revived)."""
    with conn.cursor() as cur:
        cur.execute("SELECT r.id, i.id IS NOT NULL AS stored FROM retired_items r LEFT JOIN items i USING (id)")
        rows = cur.fetchall()
    return {r["id"] for r in rows if not r["stored"]}, {r["id"] for r in rows if r["stored"]}


def export(conn: psycopg.Connection, root: Path, *, full: bool = False, now: datetime | None = None) -> dict[str, Any]:
    """Write the data files into `root`; return what was done (also stored in status.json).

    Items removed from the database by retention (issue #24) live on only in the month
    files. An incremental export never touches them. A full export keeps them from the
    previous files in `root`; it reports how many it could not find there (`archive_missing`).
    """
    now = now or datetime.now(timezone.utc)
    site = Site(root)
    previous = site.manifest()
    manifest = None if full else previous
    mode = "full" if manifest is None else "incremental"
    item_month: dict[str, str] = dict(manifest["item_month"]) if manifest else {}
    months_meta: dict[str, Any] = dict(manifest["months"]) if manifest else {}
    cards = {} if manifest is None else site.index_cards()
    upgrade = manifest is not None and not manifest.get(CARDS_HAVE_EXPLOITED_SINCE)
    if upgrade:
        log.info("publish: added exploited_since to %d index cards from the month files",
                 backfill_exploited_since(site, cards))
    since = _ts(manifest["cursor"]) - OVERLAP if manifest and manifest.get("cursor") else None
    cursor_max = since + OVERLAP if since else None

    # full export: archived copies of retired items, by month, carried over from the previous files
    carried: dict[str, set[str]] = {}
    revived_from: dict[str, str] = {}     # full export: revived id -> month of its archived copy
    archive_missing = 0
    if mode == "full":
        retired, revived = _retired_ids(conn)
        old_item_month = previous["item_month"] if previous else {}
        old_cards = site.index_cards() if previous else {}
        revived_from = {i: old_item_month[i] for i in revived if i in old_item_month}
        for id_ in retired:
            month = old_item_month.get(id_)
            if month is None:
                archive_missing += 1
                continue
            carried.setdefault(month, set()).add(id_)
            item_month[id_] = month
            if id_ in old_cards:
                cards[id_] = old_cards[id_]
        if archive_missing:
            log.warning("publish: %d retired items have no archived copy in %s; their copy is only in the "
                        "published release or the backup", archive_missing, root)

    count = 0
    written: list[str] = []
    leaving: dict[str, set[str]] = {}     # month -> ids that moved to another month
    moved_copy: dict[str, dict[str, Any]] = {}   # id -> its copy in the month it is leaving
    month_cache: dict[str, dict[str, dict[str, Any]]] = {}
    for id_, src in revived_from.items():   # full export rewrites months as it goes: read archived copies first
        if src not in month_cache:
            month_cache[src] = site.month_items(src)
        if id_ in month_cache[src]:
            moved_copy[id_] = month_cache[src][id_]
    month_cache.clear()

    def flush(month: str, fresh: list[dict[str, Any]]) -> None:
        old = site.month_items(month)
        if mode == "full":
            keep = carried.pop(month, set())
            items = {i: x for i, x in old.items() if i in keep}
        else:
            items = old
        for gone in leaving.pop(month, set()):
            items.pop(gone, None)
        for it in fresh:
            prev = items.get(it["id"]) or moved_copy.get(it["id"])
            if prev and _ts(prev["first_seen"]) < _ts(it["first_seen"]):   # re-created after retention
                it = merge_archived(prev, it)
                card = Card(**{k: it[k] for k in Card.model_fields if k in it})
                if in_window(card, now) and not is_rejected(it.get("extra")):
                    cards[it["id"]] = card_dict(card)
            items[it["id"]] = it
        months_meta[month] = site.write_month(month, items.values())
        written.append(month)

    # rows arrive ordered by publication time, so each month is complete before the next starts:
    # memory holds one month, not the whole table
    current: str | None = None
    buffer: list[dict[str, Any]] = []
    for row in _rows(conn, since):
        it = to_full(row)
        count += 1
        if cursor_max is None or row["updated_at"] > cursor_max:
            cursor_max = row["updated_at"]
        old = item_month.get(it.id)
        if old and old != it.month:      # published_at moved: remove it from its old month
            leaving.setdefault(old, set()).add(it.id)
            if old not in month_cache:
                month_cache[old] = site.month_items(old)
            if it.id in month_cache[old]:
                moved_copy[it.id] = month_cache[old][it.id]
        item_month[it.id] = it.month
        card = card_of(it)
        if in_window(card, now) and not is_rejected(it.extra):
            cards[it.id] = card_dict(card)
        else:
            cards.pop(it.id, None)
        if it.month != current:
            if current is not None:
                flush(current, buffer)
            current, buffer = it.month, []
        buffer.append(full_dict(it))
    if current is not None:
        flush(current, buffer)
    conn.commit()  # close the read transaction (Neon can scale to zero)

    clean_text = previous is not None and not previous.get(TEXT_CLEANED)
    if mode == "incremental" and count == 0 and not upgrade and not clean_text:
        return {"mode": "no-change", "changed_items": 0, "months_written": [], "index_count": len(cards)}
    for month in sorted(set(leaving) | set(carried)):   # old homes, and archive-only months, with no new rows
        flush(month, [])

    if clean_text:   # after the new rows: also covers archived items a full export carried over
        log.info("publish: cleaned the text of %d items in the existing files (1.1)",
                 clean_files_text(site, months_meta, cards))
    kept = [c for c in cards.values() if in_window(Card(**c), now)]
    for c in kept:   # cards carried over from before: notes as published now (db.visible_note)
        c["note"] = db.visible_note(c.get("note"), c.get("exploited") is True)
    index_meta = site.write_index(kept, now)

    write_atomic(root / "manifest.json", _dump({
        "format": FORMAT, "generated": _iso(now), "cursor": _iso(cursor_max),
        "months": dict(sorted(months_meta.items())), "item_month": item_month,
        CARDS_HAVE_EXPLOITED_SINCE: True, TEXT_CLEANED: True,
    }))
    result = {"mode": mode, "changed_items": count, "months_written": sorted(set(written)),
              "index_count": index_meta["count"], "index_bytes": index_meta["bytes"]}
    if archive_missing:
        result["archive_missing"] = archive_missing
    return result


def _repo() -> str | None:
    """This copy's GitHub repository (owner/name) from $GITHUB_REPOSITORY, or None if unset or odd."""
    from .http import REPO_RE
    repo = (os.environ.get("GITHUB_REPOSITORY") or "").strip()
    return repo if REPO_RE.fullmatch(repo) else None


def write_status(conn: psycopg.Connection, root: Path, publish: dict[str, Any], *, now: datetime | None = None) -> None:
    """status.json: written on every publish, data changed or not."""
    now = now or datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.execute("SELECT id, started_at, finished_at, result, sources_run, added, updated, duration_s "
                    "FROM runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1")
        run = cur.fetchone()
        cur.execute("SELECT source, last_run_at, last_success_at, consecutive_failures, last_error "
                    "FROM source_state ORDER BY source")
        sources = cur.fetchall()
        cur.execute("SELECT pg_database_size(current_database()) AS b")
        db_bytes = cur.fetchone()["b"]
    conn.commit()
    status = {
        "format": FORMAT, "generated": _iso(now), "db_bytes": db_bytes,
        "repo": _repo(),                     # status page "GitHub Actions" link; None outside Actions
        "run": None if run is None else {
            "id": run["id"], "started": _iso(run["started_at"]), "finished": _iso(run["finished_at"]),
            "result": run["result"], "sources_run": list(run["sources_run"]), "added": run["added"],
            "updated": run["updated"], "duration_s": float(run["duration_s"]) if run["duration_s"] is not None else None,
        },
        "sources": [{
            "source": s["source"], "last_run": _iso(s["last_run_at"]), "last_success": _iso(s["last_success_at"]),
            "failures": s["consecutive_failures"],
            "error": redact(s["last_error"] or "")[:ERROR_MAX] or None,
        } for s in sources],
        "publish": publish,
        "metrics": summary(conn, now=now),   # last 24 h: runs, success rate, size, budget shares (#17)
        "history": history(conn, now=now),   # status page graphs: last 48 h of runs, last 14 days
    }
    write_atomic(root / "status.json", _dump(status))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.publish", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", required=True, type=Path, help="site data directory (previous files are merged)")
    ap.add_argument("--full", action="store_true", help="ignore previous files and export everything")
    ap.add_argument("--dsn", default=os.environ.get("DATABASE_URL"), help="database URL (default: $DATABASE_URL)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    install_logging_filter()
    if not args.dsn:
        print("DATABASE_URL is not set and --dsn not given", file=sys.stderr)
        return 2
    with db.connect(args.dsn) as conn:
        result = export(conn, args.dir, full=args.full)
        write_status(conn, args.dir, result)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
