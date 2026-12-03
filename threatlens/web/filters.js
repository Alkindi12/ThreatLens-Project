// ThreatLens feed filters (Stage 2, step 2). Pure functions: no page access, so they are tested
// on their own (tests/web/filters.test.mjs) and the page only wires them to the form.
//
// A filter is a plain object; an empty value means "any":
//   { q: "", type: "", sev: [], exploited: false, platform: "", source: "", days: 0, watch: false }
// q is free text: every word must appear in the title, an identifier, a product or a vendor.
// watch: only items that match a watchlist term (a term matches like q; any term will do).
// days: published in the last N days. With exploited set, an item added to CISA KEV in those
// days also counts (exploited_since), so an old CVE that became exploited this week is "new".
// Every value from index.json is untrusted. Values here are only compared, never inserted.
"use strict";

(function (root) {
  const SEVERITIES = ["critical", "high", "medium", "low", "unrated"];
  const DAY_CHOICES = [1, 7, 30, 90];
  const DAY_MS = 86400000;
  // Sort orders. "changed" is the order of index.json (latest visible change first).
  const SORTS = ["briefing", "changed", "published", "severity", "exploited", "epss", "relevance"];
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, unrated: 0 };
  // Relevance 0-100 (Stage 3, proposal 7.1 task 5): a plain formula, worked out in the browser
  // so it never goes stale and can use this browser's watchlist. Points:
  //   severity 35 (score/10 x 35; without a score by word), exploited 25, exploit chance 15
  //   (EPSS, square root so 1 % already counts), recent 15 (published or added to CISA KEV:
  //   15 today, about half after 3 weeks), sources 5 (2.5 per extra source), watchlist 5.
  const SEV_POINTS = { critical: 32, high: 24, medium: 14, low: 5, unrated: 10 };

  function emptyFilter() {
    return { q: "", type: "", sev: [], exploited: false, platform: "", source: "", days: 0, watch: false };
  }

  function list(v) {
    return Array.isArray(v) ? v : [];
  }

  // A clean filter from untrusted input (a form, or a saved view later): unknown keys and
  // values are dropped, so a bad value can never select something odd.
  function clean(raw) {
    const f = emptyFilter();
    if (!raw || typeof raw !== "object") return f;
    if (typeof raw.q === "string") f.q = raw.q.slice(0, 200).trim().replace(/\s+/g, " ");
    if (typeof raw.type === "string") f.type = raw.type.slice(0, 64);
    if (Array.isArray(raw.sev)) f.sev = SEVERITIES.filter((s) => raw.sev.includes(s));
    f.exploited = raw.exploited === true;
    f.watch = raw.watch === true;
    if (typeof raw.platform === "string") f.platform = raw.platform.slice(0, 128);
    if (typeof raw.source === "string") f.source = raw.source.slice(0, 64);
    const d = Number(raw.days);
    f.days = DAY_CHOICES.includes(d) ? d : 0;
    return f;
  }

  function isEmpty(f) {
    return !f.q && !f.type && !f.sev.length && !f.exploited && !f.platform && !f.source && !f.days && !f.watch;
  }

  // Lower-case text used by the search, without accents ("Zürich" is found by "zurich").
  function fold(text) {
    return String(text).normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
  }

  function strings(v) {
    return list(v).filter((x) => typeof x === "string");
  }

  // Read once per card and kept beside it: published time in ms (Date.parse is the slow part),
  // the CISA KEV date in ms (0 when unknown) and the searchable text (title, identifiers, products, vendors), joined by a line break so
  // a search never matches across two fields.
  function prepare(cards) {
    let i = 0;
    for (const c of cards) {
      c._i = i++;
      const t = Date.parse(c && c.published);
      c._t = Number.isNaN(t) ? 0 : t;
      const x = typeof c.exploited_since === "string" ? Date.parse(c.exploited_since) : NaN;
      c._x = Number.isNaN(x) ? 0 : x;
      // search text: what the card shows, tags included ("sql injection", "ransomware", "windows")
      c._s = fold([typeof c.title === "string" ? c.title : "", ...strings(c.ids), ...strings(c.products),
        ...strings(c.vendors), ...strings(c.categories), ...strings(c.platforms)].join("\n"));
      c._r = staticSum(c);
      // "Latest change" time: the change time only when the note says something to a reader
      // (plainNote), else the publication time, so bookkeeping never lifts an old item to the top
      const ch = Date.parse(c && c.changed);
      c._c = !Number.isNaN(ch) && plainNote(c.note) ? Math.max(ch, c._t) : c._t;
    }
    return cards;
  }

  function sevOf(card) {
    return SEVERITIES.includes(card.sev) ? card.sev : "unrated";
  }

  // Watchlist terms as lists of folded words, ready for matching.
  function prepareTerms(terms) {
    return (Array.isArray(terms) ? terms : [])
      .filter((t) => typeof t === "string")
      .map((t) => ({ term: t, words: fold(t).split(/\s+/).filter(Boolean) }))
      .filter((t) => t.words.length);
  }

  // The first watchlist term the card matches, or "" (terms from prepareTerms).
  function watchHit(card, prepared) {
    const text = typeof card._s === "string" ? card._s : "";
    for (const t of prepared) {
      if (t.words.every((w) => text.includes(w))) return t.term;
    }
    return "";
  }

  // The cards that pass every set filter, in their original order.
  // terms: the watchlist, used only when the filter's watch is set.
  function apply(cards, filter, now, terms) {
    const f = clean(filter);
    if (isEmpty(f)) return cards.slice();
    const since = f.days ? (now === undefined ? Date.now() : now) - f.days * DAY_MS : 0;
    const sevs = f.sev.length ? new Set(f.sev) : null;
    const words = f.q ? fold(f.q).split(" ").filter(Boolean) : [];
    const watched = f.watch ? prepareTerms(terms) : null;
    const out = [];
    for (const c of cards) {
      if (f.exploited && c.exploited !== true) continue;
      if (f.type && c.type !== f.type) continue;
      if (sevs && !sevs.has(sevOf(c))) continue;
      if (since && !(c._t >= since || (f.exploited && c._x >= since))) continue;
      if (f.platform && !list(c.platforms).includes(f.platform)) continue;
      if (f.source && !list(c.sources).includes(f.source)) continue;
      if (words.length) {
        const text = typeof c._s === "string" ? c._s : "";
        if (!words.every((w) => text.includes(w))) continue;
      }
      if (watched && !watchHit(c, watched)) continue;
      out.push(c);
    }
    return out;
  }

  function num(v) {
    return typeof v === "number" && Number.isFinite(v) ? v : -1;
  }

  // One number per card for "most severe": the score, then the severity word, so an unscored
  // "critical" sorts above an unscored "high" and below every scored item.
  function sevValue(c) {
    return num(c.score) * 100 + SEV_RANK[sevOf(c)];
  }

  // The parts of relevance that never change for a card (severity, exploited, exploit chance,
  // sources). prepare() keeps their sum as c._r so a sort only adds "recent" and the watchlist.
  function staticParts(c) {
    const score = num(c.score);
    const epss = num(c.epss);
    const src = Array.isArray(c.sources) ? c.sources : [];
    let n = 0;   // distinct source names; lists are short, so a plain loop beats a Set per card
    for (let i = 0; i < src.length && n < 3; i++) {
      if (typeof src[i] === "string" && src.indexOf(src[i]) === i) n++;
    }
    return {
      severity: score >= 0 ? (Math.min(10, score) / 10) * 35 : SEV_POINTS[sevOf(c)],
      exploited: c.exploited === true ? 25 : 0,
      epss: epss >= 0 ? 15 * Math.sqrt(Math.min(1, epss)) : 0,
      sources: Math.min(5, Math.max(0, n - 1) * 2.5),
    };
  }

  function staticSum(c) {
    const p = staticParts(c);
    return p.severity + p.exploited + p.epss + p.sources;
  }

  function recentPoints(c, now) {
    const t = Math.max(c._t || 0, c._x || 0);
    return t ? 15 * Math.exp(-Math.max(0, (now - t) / DAY_MS) / 30) : 0;
  }

  // Relevance 0-100 (what the details show): the kept static sum (or worked out now) + recent + watchlist.
  function relevanceScore(c, now, watched) {
    const base = typeof c._r === "number" ? c._r : staticSum(c);
    const total = base + recentPoints(c, now) + (watched && watched.length && watchHit(c, watched) ? 5 : 0);
    return Math.max(0, Math.min(100, Math.round(total)));
  }

  // "Recent" points by whole hour of age, worked out once per sort: the sort needs no Math.exp per card.
  const RECENT_HOURS = 24 * 400;
  function recentTable() {
    const table = new Float64Array(RECENT_HOURS + 1);
    for (let h = 0; h <= RECENT_HOURS; h++) table[h] = 15 * Math.exp(-h / 24 / 30);
    return table;
  }

  // Relevance of one card: { score: 0-100, parts: {severity, exploited, epss, recent, sources, watchlist} }.
  // now: ms; watched: prepareTerms() output or null. Untrusted values only ever lower the score.
  function relevance(c, now, watched) {
    const at = now === undefined ? Date.now() : now;
    const parts = { ...staticParts(c), recent: recentPoints(c, at),
      watchlist: watched && watched.length && watchHit(c, watched) ? 5 : 0 };
    for (const k of Object.keys(parts)) parts[k] = Math.round(parts[k] * 10) / 10;
    return { score: relevanceScore(c, at, watched), parts };
  }

  // Briefing (1.1, the default order): what a reader should see first, in short groups, then the rest.
  //   3 newly exploited: added to CISA KEV in the last 7 days, newest first
  //   2 news and breaches from the last 14 days, newest first (there are few; with no score they sank)
  //   1 critical flaws published in the last 24 hours, highest score first
  //   0 everything else, latest visible change first (as "Latest change")
  const BRIEF_EXPLOITED_DAYS = 7;
  const BRIEF_NEWS_DAYS = 14;
  const BRIEF_CRITICAL_HOURS = 24;
  const BRIEFING_GROUPS = ["Everything else, latest change first", "Critical, published in the last 24 hours",
    "News and breaches, last 14 days", "Newly exploited, last 7 days"];
  function briefingGroup(c, now) {
    if (c.exploited === true && c._x && now - c._x < BRIEF_EXPLOITED_DAYS * DAY_MS) return 3;
    if ((c.type === "news" || c.type === "breach") && c._t && now - c._t < BRIEF_NEWS_DAYS * DAY_MS) return 2;
    if (sevOf(c) === "critical" && c.type !== "patch" && c._t && now - c._t < BRIEF_CRITICAL_HOURS * 3600000) return 1;
    return 0;
  }
  function briefingKey(c, now) {
    const g = briefingGroup(c, now);
    const within = g === 3 ? c._x : g === 2 ? c._t : g === 1 ? num(c.score) * 1e13 + (c._t || 0) : c._c || 0;
    return [g, within];
  }

  // A sorted copy. Ties keep the index.json order, so every sort is stable and repeatable.
  // exploited: exploited items first, most severe first among them.
  // ctx (relevance only): { now, terms } with the watchlist terms.
  function sort(cards, key, ctx) {
    const k = SORTS.includes(key) ? key : "changed";
    if (k === "changed") return cards.slice().sort((a, b) => (b._c || 0) - (a._c || 0) || (a._i || 0) - (b._i || 0));
    const now = ctx && typeof ctx.now === "number" ? ctx.now : Date.now();
    if (k === "briefing") {
      return cards.map((c) => [briefingKey(c, now), c])
        .sort((x, y) => y[0][0] - x[0][0] || y[0][1] - x[0][1] || (x[1]._i || 0) - (y[1]._i || 0))
        .map((p) => p[1]);
    }
    const watched = ctx && ctx.terms ? prepareTerms(ctx.terms) : null;
    const recent = k === "relevance" ? recentTable() : null;
    // relevance sorts on the unrounded score (same order as the shown whole numbers, fewer ties)
    const relevanceKey = (c) => {
      const t = c._t > c._x ? c._t : c._x || 0;
      const h = t ? Math.floor((now - t) / 3600000) : -1;
      const r = h < 0 ? (t ? 15 : 0) : h > RECENT_HOURS ? 0 : recent[h];
      return (typeof c._r === "number" ? c._r : staticSum(c)) + r + (watched && watched.length && watchHit(c, watched) ? 5 : 0);
    };
    const value = {
      published: (c) => c._t || 0,
      severity: sevValue,
      exploited: (c) => (c.exploited === true ? 1e6 : 0) + sevValue(c),
      epss: (c) => num(c.epss),
      relevance: relevanceKey,
    }[k];
    return cards.map((c) => [value(c), c])                      // each key computed once
      .sort((x, y) => y[0] - x[0] || (x[1]._i || 0) - (y[1]._i || 0))
      .map((p) => p[1]);
  }

  // A change note in plain words for readers (1.1). The data keeps the database's own note, e.g.
  // "source added: nvd; cwes changed; severity unrated → 9.8 (nvd)"; this shows "Severity rated 9.8
  // (NVD)". Bookkeeping parts (field names, NVD joining) are left out; "" means nothing to show.
  // sourceNames: { cisa_kev: "CISA KEV", ... } for "source added: x".
  const QUIET_SOURCES = ["nvd", "epss"];
  const ORIGIN = { vendor: "vendor", nvd: "NVD", estimated: "estimate" };
  function notePart(part, sourceNames) {
    let m;
    if (/^(now an exploited vulnerability|exploited: no → yes.*)$/.test(part)) return "Now known to be exploited";
    if ((m = /^exploited since (\d{4}-\d{2}-\d{2})$/.exec(part))) return `Exploited since ${m[1]}`;
    if ((m = /^severity unrated → ([\d.]+) \((\w+)\)$/.exec(part))) return `Severity rated ${m[1]} (${ORIGIN[m[2]] || m[2]})`;
    if ((m = /^severity ([\d.]+) → ([\d.]+) \((\w+)\)$/.exec(part))) return `Severity ${m[1]} → ${m[2]} (${ORIGIN[m[3]] || m[3]})`;
    if ((m = /^EPSS (\d+) % → (\d+) %$/.exec(part))) return `Exploit chance ${m[1]} % → ${m[2]} %`;
    if (/^EPSS \d+ %$/.test(part)) return "";
    if (/^(title|summary) (changed|added)$/.test(part)) return "Description updated";
    if ((m = /^(products|vendors|identifiers|platforms|categories|countries|sectors) added: (.+)$/.exec(part))) {
      const what = { products: "More products", vendors: "More vendors", identifiers: "Also listed as",
        platforms: "Platform", categories: "Type", countries: "Country", sectors: "Sector" }[m[1]];
      return `${what}: ${m[2]}`;
    }
    if ((m = /^source added: (\w+)$/.exec(part))) {
      if (QUIET_SOURCES.includes(m[1])) return "";
      const names = sourceNames || {};
      return `Also listed by ${Object.prototype.hasOwnProperty.call(names, m[1]) ? names[m[1]] : m[1]}`;
    }
    if (/^kev_(due_date|ransomware) (added|changed)$/.test(part)) return "CISA KEV details updated";
    if (/^[a-z]+(_[a-z0-9]+)* (added|changed)$/.test(part)) return "";      // other field names: bookkeeping
    return part;
  }

  function plainNote(note, sourceNames) {
    if (typeof note !== "string") return "";
    const out = [];
    for (const raw of note.split(";")) {
      const p = notePart(raw.trim(), sourceNames);
      if (p && !out.includes(p)) out.push(p);
    }
    return out.join(" · ");
  }

  // Same-day repeats (1.1): vendors publish many flaws under one title on one day (108 x "Microsoft
  // Office Word Remote Code Execution Vulnerability" on Patch Tuesday, 206 IBM bulletins). In a sorted
  // list, the first card of each title + publication day stands for the rest; the others are listed
  // under it. Exploited flaws, news and breaches are never folded away.
  function groupKey(c) {
    if (!c || c.exploited === true || c.type === "news" || c.type === "breach") return "";
    const t = typeof c.title === "string" ? fold(c.title).trim() : "";
    const d = typeof c.published === "string" ? c.published.slice(0, 10) : "";
    return t && d ? `${t}\n${d}` : "";
  }

  // { cards: the list with repeats folded, more: Map(id of the first card -> [the others, in order]) }
  function group(sorted) {
    const first = new Map();
    const more = new Map();
    const cards = [];
    for (const c of sorted) {
      const k = groupKey(c);
      const head = k ? first.get(k) : undefined;
      if (head) {
        if (!more.has(head.id)) more.set(head.id, []);
        more.get(head.id).push(c);
        continue;
      }
      if (k) first.set(k, c);
      cards.push(c);
    }
    return { cards, more };
  }

  // Choices for the drop-downs: [value, count] for every value seen, most common first.
  function choices(cards, field) {
    const counts = new Map();
    for (const c of cards) {
      const v = c && c[field];
      for (const x of Array.isArray(v) ? v : [v]) {
        if (typeof x === "string" && x) counts.set(x, (counts.get(x) || 0) + 1);
      }
    }
    return [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  }

  root.TLFilters = { SEVERITIES, DAY_CHOICES, SORTS, emptyFilter, clean, isEmpty, prepare, apply, sort, choices, relevance,
    prepareTerms, watchHit, plainNote, briefingGroup, BRIEFING_GROUPS, group };
})(typeof window !== "undefined" ? window : globalThis);
