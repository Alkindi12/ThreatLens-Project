"""The weekly summary email: what happened this week, with related events put together.

Feature request 2026-11-27: at the end of each week, one email that sums up the week; when
nothing interesting happened, no email. Built from the feed cards only (index.json, plus the
month files of the few items shown, for their AI summary and source link), never the database.

"Interesting" (any one is enough):
  - a vulnerability first published this week was also exploited this week (CISA KEV);
    older vulnerabilities newly added to KEV are left out (design decision 2026-11-27),
  - a data breach was reported,
  - a critical vulnerability with an EPSS score of 10 % or more,
  - a story: one CVE seen in 3+ sources, or exploited and covered by more than one item.
Plain counts of new critical CVEs are not enough on their own: there are dozens every day.

Correlation, all from fields the cards already carry:
  - stories: cards that share a CVE (or other) ID are one event: the CVE record, the vendor
    advisories that fix it, the news that reports it, the KEV entry;
  - newly exploited: whether a fix or vendor advisory was seen for the same ID;
  - vendors: vendors with several serious items this week, with the news that names them;
  - trends: categories that rose against the previous week.
"""

from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping
from urllib.parse import quote

WEEK = timedelta(days=7)
VENDOR_SOURCES = {"msrc", "redhat", "cisco", "ubuntu", "ghsa"}     # a fix or vendor advisory
NEWS_TYPES = {"news", "breach"}
SERIOUS = {"critical", "high"}
EPSS_HIGH = 0.10
MAX_STORIES, MAX_EXPLOITED, MAX_VENDORS, MAX_NEWS = 5, 10, 5, 8
SEV_TEXT = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "unrated": "Not rated"}
SOURCE_TEXT = {"cisa_kev": "CISA KEV", "cve_program": "CVE", "nvd": "NVD", "epss": "EPSS", "msrc": "Microsoft",
               "redhat": "Red Hat", "cisco": "Cisco", "ghsa": "GitHub", "ubuntu": "Ubuntu", "cert_eu": "CERT-EU",
               "hibp": "HIBP", "ncsc": "NCSC", "cisa_news": "CISA news", "cisa_advisories": "CISA advisories",
               "cisa_ics": "CISA ICS advisories"}


def _ts(v: str) -> datetime:
    v = v if "T" in v else v + "T00:00:00Z"
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def _in(v: str | None, start: datetime, end: datetime) -> bool:
    if not v:
        return False
    try:
        return start <= _ts(v) < end
    except ValueError:
        return False


BULLETIN_SOURCES = {"cert_eu", "ncsc", "cisa_news", "cisa_advisories"}   # not cisa_ics: ~6 product advisories a week
NOT_A_TREND = {"Patch release"}


def _kinds(c: Mapping[str, Any]) -> set[str]:
    """What an item says about its IDs: a record, a fix, a bulletin/news, an exploitation."""
    k = set()
    t, srcs = c.get("type"), set(c.get("sources") or [])
    if t in ("vulnerability", "exploited_vulnerability"):
        k.add("record")
    if t == "patch" or srcs & VENDOR_SOURCES:
        k.add("fix")
    if t in NEWS_TYPES or srcs & BULLETIN_SOURCES:
        k.add("bulletin")
    if c.get("exploited"):
        k.add("exploited")
    return k


def _rank(c: Mapping[str, Any]) -> tuple:
    sev = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(c.get("sev"), 0)
    return (bool(c.get("exploited")), sev, c.get("score") or 0, c.get("epss") or 0, c["id"])


@dataclass
class Story:
    key: str                         # the shared ID
    cards: list[Mapping[str, Any]]
    sources: list[str]

    @property
    def lead(self) -> Mapping[str, Any]:
        """The bulletin or news item when there is one (it tells the story), else the most serious."""
        bulletins = [c for c in self.cards if "bulletin" in _kinds(c)]
        return max(bulletins or self.cards, key=_rank)


@dataclass
class Week:
    start: datetime
    end: datetime
    new: int = 0
    critical: int = 0
    exploited: list[Mapping[str, Any]] = field(default_factory=list)
    fixed: dict[str, list[str]] = field(default_factory=dict)          # exploited card id -> fix/advisory sources

    def exploited_groups(self) -> list[list[Mapping[str, Any]]]:
        """Newly exploited items of the same vendor and product, together (most relevant first)."""
        def names(c: Mapping[str, Any], k: str) -> set[str]:
            return {str(v).strip().casefold() for v in (c.get(k) or []) if str(v).strip()}
        groups: list[tuple[set[str], set[str], list[Mapping[str, Any]]]] = []
        for c in self.exploited:            # same vendor and a shared product name, in any order
            vs, ps = names(c, "vendors"), names(c, "products")
            g = next((g for g in groups if vs and ps and g[0] & vs and g[1] & ps), None) if vs and ps else None
            if g:
                g[0].update(vs); g[1].update(ps); g[2].append(c)
            else:
                groups.append((set(vs), set(ps), [c]))
        return [g[2] for g in groups]
    stories: list[Story] = field(default_factory=list)
    vendors: list[tuple[str, int, int, list[str]]] = field(default_factory=list)   # name, serious, exploited, news
    trends: list[tuple[str, int, int]] = field(default_factory=list)   # category, this week, last week
    breaches: list[Mapping[str, Any]] = field(default_factory=list)
    news: list[Mapping[str, Any]] = field(default_factory=list)
    epss_high: list[Mapping[str, Any]] = field(default_factory=list)

    @property
    def interesting(self) -> bool:
        return bool(self.exploited or self.breaches or self.epss_high or self.stories)


def analyse(cards: list[Mapping[str, Any]], end: datetime) -> Week:
    start, prev = end - WEEK, end - 2 * WEEK
    w = Week(start=start, end=end)
    this = [c for c in cards if _in(c.get("published"), start, end)]
    last = [c for c in cards if _in(c.get("published"), prev, start)]
    # Owner 2026-11-27: this week's news only. Exploited this week AND first published this week:
    # an older vulnerability that is newly exploited is left out, however serious.
    w.exploited = sorted((c for c in this if c.get("exploited") and _in(c.get("exploited_since"), start, end)),
                         key=_rank, reverse=True)
    week_cards = {c["id"]: c for c in this}
    w.new, w.critical = len(this), sum(c.get("sev") == "critical" for c in this)

    # Every card (any age) that shares an ID with this week's cards: a fix published last month
    # still answers "is there a patch for this week's exploited CVE?".
    by_id: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for c in cards:
        for i in c.get("ids") or []:
            by_id[i].append(c)

    for c in w.exploited:
        related = {o["id"]: o for i in c.get("ids") or [] for o in by_id[i] if o["id"] != c["id"]}
        names = {SOURCE_TEXT.get(x, x) for o in [c, *related.values()] for x in (o.get("sources") or [])
                 if x in VENDOR_SOURCES}
        patches = sum(o.get("type") == "patch" for o in related.values())
        w.fixed[c["id"]] = sorted(names) + ([f"{patches} fix release{'s' if patches != 1 else ''}"] if patches else [])

    # Stories: one ID seen as different KINDS of item (a record, a fix, a bulletin or news, the
    # exploitation), not just many releases of one vendor's patch. Each card shown at most once.
    candidates = []
    for key in {i for c in week_cards.values() for i in c.get("ids") or []}:
        group = {o["id"]: o for o in by_id[key] if o["id"] in week_cards}      # this week's items only
        if len(group) < 2:
            continue
        kinds = {k for o in group.values() for k in _kinds(o)}
        if not (len(kinds) >= 3 or ("bulletin" in kinds and len(kinds) >= 2)):
            continue
        srcs = sorted({x for o in group.values() for x in o.get("sources") or []})
        score = 3 * len(kinds) + 5 * ("exploited" in kinds) + 3 * ("bulletin" in kinds) + len(srcs) \
            + 2 * any(o.get("sev") == "critical" for o in group.values())
        candidates.append((score, key, list(group.values()), srcs))
    shown: set[str] = set()
    for _, key, group, srcs in sorted(candidates, key=lambda t: (t[0], t[1]), reverse=True):
        if len(w.stories) == MAX_STORIES:
            break
        if any(o["id"] in shown for o in group):
            continue
        shown.update(o["id"] for o in group)
        w.stories.append(Story(key=key, cards=sorted(group, key=_rank, reverse=True), sources=srcs))

    w.breaches = [c for c in this if c.get("type") == "breach"][:MAX_NEWS]
    w.news = [c for c in this if c.get("type") == "news"][:MAX_NEWS]
    w.epss_high = sorted((c for c in this if c.get("sev") == "critical" and (c.get("epss") or 0) >= EPSS_HIGH
                          and c["id"] not in {e["id"] for e in w.exploited}),
                         key=lambda c: c.get("epss") or 0, reverse=True)[:5]

    serious, exp = Counter(), Counter()
    exploited_ids = {c["id"] for c in w.exploited}
    for c in week_cards.values():
        if c.get("type") not in ("vulnerability", "exploited_vulnerability"):
            continue                       # count vulnerabilities, not each patch release
        for v in set(c.get("vendors") or []):
            if c.get("sev") in SERIOUS:
                serious[v] += 1
            if c["id"] in exploited_ids:
                exp[v] += 1
    titles = [(str(n.get("title") or ""), n) for n in w.news + w.breaches]
    for v, n in serious.most_common():
        if len(w.vendors) == MAX_VENDORS or n < 5:
            break
        pat = re.compile(rf"\b{re.escape(v)}\b", re.I) if len(v) >= 4 else None
        mentions = [t[:120] for t, _ in titles if pat and pat.search(t)][:2]
        w.vendors.append((v, n, exp[v], mentions))

    now_c = Counter(cat for c in this for cat in c.get("categories") or [])
    then_c = Counter(cat for c in last for cat in c.get("categories") or [])
    rises = [(cat, n, then_c[cat]) for cat, n in now_c.items() if cat not in NOT_A_TREND and n >= 10 and n >= 1.5 * max(then_c[cat], 1)]
    w.trends = sorted(rises, key=lambda t: t[1] / max(t[2], 1), reverse=True)[:3]
    return w


# ---------------------------------------------------------------------------
# Writing the email
# ---------------------------------------------------------------------------


def _one(v: Any, limit: int = 160) -> str:
    s = " ".join(str(v or "").split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _common_prefix(titles: list[str]) -> str:
    """The words all titles start with ("Danfoss AK-SM 800A Series"), or ""."""
    words = [t.split() for t in titles]
    out = []
    for parts in zip(*words):
        if len(set(parts)) != 1:
            break
        out.append(parts[0])
    return " ".join(out)


def _sentences(v: Any, limit: int) -> str:
    """Whole sentences up to `limit` characters (cut at a word only if one sentence is longer)."""
    s = " ".join(str(v or "").split())
    if len(s) <= limit:
        return s
    cut = s.rfind(". ", 0, limit)
    return s[: cut + 1] if cut > limit // 3 else _one(s, limit)


def _ai(full: Mapping[str, Mapping[str, Any]], cid: str) -> list[tuple[str, str]]:
    """The AI summary as [("What happened", ...), ("How it happened", ...)]; parts it could
    not find in the source ("Not yet disclosed.") are left out."""
    e = (full.get(cid) or {}).get("explanation") or {}
    out = []
    for key, label in (("what_happened", "What happened"), ("how_it_works", "How it happened")):
        text = str(e.get(key) or "")
        if text and not text.startswith("Not yet disclosed"):
            out.append((label, _sentences(text, 480)))
    return out


def _source_text(full: Mapping[str, Mapping[str, Any]], cid: str) -> list[tuple[str, str]]:
    """First sentences of the item's own source text, when it has no AI summary."""
    text = str((full.get(cid) or {}).get("summary") or "").strip()
    return [("From the source", _sentences(text, 360))] if len(text) >= 40 else []


def _src(full: Mapping[str, Mapping[str, Any]], cid: str) -> str | None:
    for link in (full.get(cid) or {}).get("links") or []:
        url = str(link.get("url") or "")
        if url.lower().startswith(("https://", "http://")) and not any(c.isspace() or c in "<>\"'" for c in url):
            return url
    return None


def ids_to_load(w: Week) -> list[Mapping[str, Any]]:
    """The cards whose month-file entries the email shows (AI summary, source link)."""
    out = {g[0]["id"]: g[0] for g in w.exploited_groups()[:MAX_EXPLOITED]}
    for s in w.stories:
        for c in [s.lead] + [c for c in s.cards if "record" in _kinds(c)][:3]:
            out.setdefault(c["id"], c)
    for c in w.breaches + w.epss_high:
        out.setdefault(c["id"], c)
    return list(out.values())


def subject(w: Week) -> str:
    span = f"{w.start:%b %d}–{(w.end - timedelta(seconds=1)):%b %d}"
    bits = []
    if w.exploited:
        bits.append(f"{len(w.exploited)} newly exploited")
    if w.breaches:
        bits.append(f"{len(w.breaches)} breach{'es' if len(w.breaches) != 1 else ''}")
    if w.stories:
        bits.append(f"{len(w.stories)} linked stor{'ies' if len(w.stories) != 1 else 'y'}")
    if not bits:
        bits.append(f"{w.critical} critical")
    return f"ThreatLens week {span}: " + ", ".join(bits)


# Comic theme (the site's "comic" Display theme): yellow masthead, the red TL logo, ink
# frames, coloured section labels and badges. Inline styles only: mail apps drop <style>,
# outside fonts and images, so the poster face falls back to the device's heavy fonts.
INK, PAPER, CARD = "#141414", "#fff4d6", "#ffffff"
DISPLAY = "Bangers,'Luckiest Guy',Impact,Haettenschweiler,'Arial Narrow Bold','Arial Black',sans-serif"
# Small labels (badges, buttons, the TL seal) use a bold system face: at 12-15px the poster
# fallback (Impact, one weight only) gets fake-bolded by mail apps and smears.
LABEL = "'Segoe UI',-apple-system,Roboto,Helvetica,Arial,sans-serif"
BODY = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
SEV_COLOR = {"critical": ("#c8102e", "#ffffff"), "high": ("#ff7a1a", INK), "medium": ("#ffd23f", INK),
             "low": ("#1645a8", "#ffffff"), "unrated": ("#575757", "#ffffff")}
SECTION_COLOR = {"exploited": ("#c8102e", "#ffffff"), "stories": ("#1645a8", "#ffffff"),
                 "breaches": ("#3ec1d3", INK), "epss": ("#ff7a1a", INK), "vendors": ("#ffd23f", INK),
                 "rising": ("#129a4a", "#ffffff"), "news": ("#575757", "#ffffff"), "short": ("#141414", "#ffd23f")}
GOOD, WARN = ("#129a4a", "#ffffff"), ("#e08a00", INK)


def _badge(text: str, colors: tuple[str, str]) -> str:
    bg, fg = colors
    return (f'<span style="display:inline-block;background:{bg};color:{fg};border:2px solid {INK};'
            f'border-radius:4px;padding:1px 7px;margin:0 4px 4px 0;font:700 12px/1.5 {LABEL};'
            f'letter-spacing:.03em;text-transform:uppercase">{html.escape(text)}</span>')


class _Doc:
    """Builds the plain-text and HTML bodies side by side; every value is escaped for HTML."""

    def __init__(self) -> None:
        self.text: list[str] = []
        self.html: list[str] = []

    def h(self, title: str, kind: str, note: str = "") -> None:
        self.text += ["", title.upper(), "=" * len(title)] + ([note] if note else [])
        self.html.append(f'<div style="margin:26px 0 10px">{_badge(title, SECTION_COLOR[kind])}'
                         + (f'<div style="font:13px/1.4 {BODY};color:#474747;margin-top:2px">{html.escape(note)}</div>'
                            if note else "") + "</div>")

    def p(self, text: str, muted: bool = False) -> None:
        self.text.append(text)
        style = "color:#474747;font-size:12px;" if muted else f"color:{INK};font-size:14px;"
        self.html.append(f'<p style="margin:0 0 8px;font-family:{BODY};{style}line-height:1.45">{html.escape(text)}</p>')

    def item(self, head: str, badges: list[tuple[str, tuple[str, str]]], why: str | None,
             parts: list[tuple[str, str]], links: list[tuple[str, str | None]]) -> None:
        self.text.append(f"* {head}")
        self.text.append("    [" + " | ".join(b for b, _ in badges) + "]" + (f" {why}" if why else ""))
        self.text += [f"    {label}: {t}" for label, t in parts]
        self.text += [f"    {label}: {url}" for label, url in links if url]
        self.text.append("")
        h = [f'<div style="background:{CARD};border:3px solid {INK};border-radius:6px;box-shadow:4px 4px 0 {INK};'
             f'padding:12px 14px;margin:0 0 16px">',
             "".join(_badge(b, c) for b, c in badges),
             f'<div style="font:700 16px/1.35 {BODY};color:{INK};margin:4px 0 6px">{html.escape(head)}</div>']
        if why:
            h.append(f'<div style="font:600 13px/1.4 {BODY};color:#b00d27;margin:0 0 6px">{html.escape(why)}</div>')
        for label, t in parts:
            h.append(f'<div style="font:14px/1.5 {BODY};color:#2b2b2b;margin:0 0 6px">'
                     f'<b style="color:#1645a8">{html.escape(label)}:</b> {html.escape(t)}</div>')
        a = [f'<a href="{html.escape(u, quote=True)}" style="display:inline-block;background:#1645a8;color:#ffffff;'
             f'text-decoration:none;border:2px solid {INK};border-radius:4px;padding:3px 10px;margin:4px 6px 0 0;'
             f'font:700 12px/1.5 {LABEL};letter-spacing:.03em;text-transform:uppercase">{html.escape(label)}</a>'
             for label, u in links if u]
        if a:
            h.append("<div>" + "".join(a) + "</div>")
        self.html.append("".join(h) + "</div>")


def _sev_badges(c: Mapping[str, Any]) -> list[tuple[str, tuple[str, str]]]:
    sev = str(c.get("sev") or "unrated")
    out = [(SEV_TEXT.get(sev, "Not rated") + (f" {c['score']:g}" if c.get("score") is not None else ""),
            SEV_COLOR.get(sev, SEV_COLOR["unrated"]))]
    if c.get("exploited"):
        out.append(("Exploited", SEV_COLOR["critical"]))
    return out


def _why(c: Mapping[str, Any], *, exploited: bool = False) -> str | None:
    """Why the reader should care, in words: who is attacking, how likely, how bad."""
    bits = []
    if exploited or c.get("exploited"):
        bits.append("Attackers are already using this")
    epss = c.get("epss") or 0
    if epss >= EPSS_HIGH:
        bits.append(f"{epss * 100:.0f} % chance of attacks in the next 30 days (EPSS)")
    if not bits and c.get("sev") == "critical":
        bits.append("Critical: can give an attacker serious control; fix soon if you use it")
    return ". ".join(bits) + "." if bits else None


def health(status: Mapping[str, Any] | None, end: datetime) -> str | None:
    """One line on how the system ran this week, from status.json's daily history, plus GitHub's own
    count of failed update runs ("github_runs"), which also sees runs that never reached the database."""
    try:
        days = [d for d in (status or {}).get("history", {}).get("days", [])
                if _in(str(d.get("day")), (end - WEEK).replace(hour=0, minute=0, second=0, microsecond=0), end)]
        runs, ok = sum(int(d.get("runs") or 0) for d in days), sum(int(d.get("ok") or 0) for d in days)
        shares = (status or {}).get("metrics", {}).get("budget_share") or {}
        worst = max(shares.items(), key=lambda kv: kv[1]) if shares else None
    except (TypeError, ValueError, AttributeError):
        return None
    if not runs:
        return None
    line = f"System: {ok} of {runs} update runs fully OK this week"
    gh = (status or {}).get("github_runs") or {}
    try:                                # runs that failed before they could record themselves
        failed, total = int(gh.get("failed") or 0), int(gh.get("total") or 0)
    except (TypeError, ValueError, AttributeError):
        failed = total = 0
    if failed and total:
        line += f"; GitHub Actions: {failed} of {total} update runs failed"
    if worst:
        line += f"; highest free-plan use {worst[0]} {worst[1] * 100:.0f} %"
    return line + "."


def render(w: Week, full: Mapping[str, Mapping[str, Any]], site: str | None,
           status: Mapping[str, Any] | None = None, overview: str | None = None) -> tuple[str, str]:
    """(plain text, HTML in the comic theme). CVE numbers are left out on purpose:
    the reader uses the source link for the full story."""
    page = (lambda cid: f"{site}#item={quote(cid, safe='')}") if site else (lambda cid: None)
    d = _Doc()
    span = f"{w.start:%a %d %b} to {(w.end - timedelta(seconds=1)):%a %d %b %Y}"
    d.p(f"{span} (UTC): {w.new:,} new items, {w.critical:,} of them critical; "
        f"{len(w.exploited)} vulnerabilities became exploited.")

    if overview:          # 1.2: written by threatlens.weekly_ai and checked there; plain text, escaped here
        d.h("The week in short", "short", "AI-written from this week's items below. Check the items before acting.")
        d.p(overview)

    if w.exploited:
        d.h("Newly exploited", "exploited", "Attackers are using these now (CISA list of exploited vulnerabilities).")
        groups = w.exploited_groups()
        for g in groups[:MAX_EXPLOITED]:
            lead = g[0]
            fixes = sorted({f for c in g for f in w.fixed.get(c["id"]) or []})
            badges = _sev_badges(lead) + [("Fix seen: " + ", ".join(fixes), GOOD) if fixes else ("No fix seen yet", WARN)]
            if len(g) > 1:
                badges.insert(1, (f"{len(g)} flaws", ("#141414", "#ffffff")))
            parts = []
            if len(g) == 1:
                head = _one(lead.get("title"))
            else:
                prefix = _common_prefix([str(c.get("title") or "") for c in g])
                head = f"{prefix or _one(lead.get('title'), 80)}: {len(g)} vulnerabilities exploited"
                kinds = [_one(str(c.get("title") or "")[len(prefix):].replace(" Vulnerability", ""), 60) for c in g]
                parts.append(("Weaknesses", "; ".join(k for k in kinds if k)))
            parts += _ai(full, lead["id"])
            d.item(head, badges, _why(lead, exploited=True), parts,
                   [("Read the source", _src(full, lead["id"])), ("Details", page(lead["id"]))])
        if len(groups) > MAX_EXPLOITED:
            d.p(f"… and {len(groups) - MAX_EXPLOITED} more on your page.", muted=True)

    if w.stories:
        d.h("Linked stories", "stories", "One event reported by several sources: the warning, the flaw and the fixes together.")
        for s in w.stories:
            lead = s.lead
            fixes = [c for c in s.cards if c.get("type") == "patch"]
            fix_by = sorted({SOURCE_TEXT.get(x, x) for c in fixes for x in c.get("sources") or [] if x in VENDOR_SOURCES})
            records = [c for c in s.cards if "record" in _kinds(c)]
            worst = max(records, key=_rank) if records else None
            badges = _sev_badges(worst) if worst else []
            if any(c.get("exploited") for c in s.cards) and not any(b == "Exploited" for b, _ in badges):
                badges.append(("Exploited", SEV_COLOR["critical"]))
            if fixes:
                badges.append((f"{len(fixes)} fix release{'s' if len(fixes) != 1 else ''}"
                               + (f" ({', '.join(fix_by)})" if fix_by else ""), GOOD))
            badges.append(("Sources: " + ", ".join(SOURCE_TEXT.get(x, x) for x in s.sources), ("#3ec1d3", INK)))
            parts = []
            others = [_one(c.get("title"), 100) for c in s.cards if c["id"] != lead["id"] and c.get("type") != "patch"][:2]
            if others:
                parts.append(("Also reported as", " | ".join(others)))
            # The story's own words only: the lead's AI summary, else the vulnerability record's,
            # else the lead's source text. Never a fix release's summary (it is about that release).
            ai = _ai(full, lead["id"]) or next((a for c in records if (a := _ai(full, c["id"]))), []) \
                or _source_text(full, lead["id"])
            parts += ai
            why = _why(worst) if worst else ("Attackers are already using this." if "Exploited" in [b for b, _ in badges] else None)
            d.item(_one(lead.get("title")), badges, why, parts,
                   [("Read the source", _src(full, lead["id"])), ("Details", page(lead["id"]))])

    if w.breaches:
        d.h("Data breaches", "breaches", "Accounts or personal data exposed. Check whether you use the service.")
        for c in w.breaches:
            d.item(_one(c.get("title")), [("Breach", SECTION_COLOR["breaches"])], None,
                   _ai(full, c["id"]) or _source_text(full, c["id"]),
                   [("Read the source", _src(full, c["id"])), ("Details", page(c["id"]))])

    if w.epss_high:
        d.h("Likely to be attacked soon", "epss", "Critical, not yet seen exploited, but a high chance of attacks (EPSS 10 %+).")
        for c in w.epss_high:
            parts = [("Affects", ", ".join((c.get("vendors") or [])[:2] + (c.get("products") or [])[:2]))] \
                + _ai(full, c["id"])
            d.item(_one(c.get("title")), _sev_badges(c), _why(c), parts,
                   [("Read the source", _src(full, c["id"])), ("Details", page(c["id"]))])

    if w.vendors:
        d.h("Vendors with the most serious flaws", "vendors")
        for v, n, e, mentions in w.vendors:
            line = f"{v}: {n} critical or high" + (f", {e} newly exploited" if e else "")
            d.p(line + (f". In the news: {' | '.join(mentions)}" if mentions else ""))

    if w.trends:
        d.h("Rising this week", "rising")
        for cat, n, before in w.trends:
            d.p(f"{cat}: {n} items (previous week {before})")

    if w.news:
        d.h("Other news", "news")
        for c in w.news:
            d.p(_one(c.get("title")))

    d.p("")
    if line := health(status, w.end):
        d.p(line, muted=True)
    d.p("AI summaries are machine-written: check the source before acting. Linked items share an ID; "
        "that does not prove one caused the other.", muted=True)
    d.p("You get this email only in weeks when something worth telling happened.", muted=True)
    masthead = (f'<div style="background:#ffd23f;border:3px solid {INK};border-radius:6px;box-shadow:4px 4px 0 {INK};'
                f'padding:12px 16px;margin:0 0 18px">'
                f'<span style="display:inline-block;width:34px;height:34px;line-height:34px;text-align:center;'
                f'background:#c8102e;color:#ffffff;border:3px solid {INK};border-radius:50%;font:700 14px/34px {LABEL};'
                f'vertical-align:middle;margin-right:10px">TL</span>'
                f'<span style="font:400 28px/1 {DISPLAY};color:{INK};letter-spacing:.04em;text-transform:uppercase;'
                f'vertical-align:middle">ThreatLens</span>'
                f'<div style="font:700 13px/1.4 {LABEL};color:{INK};letter-spacing:.05em;text-transform:uppercase;'
                f'margin-top:6px">Weekly summary · {html.escape(span)}</div></div>')
    body = masthead + "".join(d.html)
    return "\n".join(["THREATLENS WEEKLY SUMMARY", ""] + d.text).strip() + "\n", (
        f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f'<title>ThreatLens weekly summary</title></head><body style="margin:0;background:{PAPER}">'
        f'<div style="max-width:700px;margin:0 auto;padding:18px 14px;background:{PAPER};font-family:{BODY}">'
        f"{body}</div></body></html>")
