// ThreatLens feed page (Stage 1, issue #14).
//
// Security rules (issue #37, docs/data-format.md):
// - every value from the data files is untrusted: it is only ever set with textContent,
//   never parsed as HTML, never evaluated, never used as a URL unless it is http(s);
// - no inline code, no outside resources (the Content-Security-Policy enforces it).
"use strict";

const PAGE = 100;                       // cards rendered per step; keeps the page fast with 20,000+ items
const REF_LIMIT = 15;                   // references shown in the detail view
const DATA = "data/";
const TYPE_LABEL = {
  vulnerability: "Vulnerability",
  exploited_vulnerability: "Exploited vulnerability",
  patch: "Patch / advisory",
  attack: "Attack",
  breach: "Breach",
  news: "News",
};
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unrated: "Unrated" };
const SOURCE_LABEL = {
  cisa_kev: "CISA KEV", cve_program: "CVE Program", nvd: "NVD", epss: "FIRST EPSS", msrc: "Microsoft MSRC",
  redhat: "Red Hat", cisco: "Cisco PSIRT", ghsa: "GitHub advisories", ubuntu: "Ubuntu USN", cert_eu: "CERT-EU", hibp: "Have I Been Pwned", ncsc: "NCSC", cisa_news: "CISA news", cisa_advisories: "CISA advisories", cisa_ics: "CISA ICS advisories",
};

let all = [];                           // every card in index.json
let cards = [];                         // the cards that pass the filters, same-day repeats folded
let more = new Map();                   // first card id -> its folded same-day repeats (TLFilters.group)
let headOf = new Map();                 // folded card id -> the id of the card it is listed under
let shown = 0;
let filterNote = "";                    // "· filtered from 111,226 in 12 ms" while a filter is set
let watch = { terms: [], views: [] };   // watchlist and saved views (store.js), only in this browser
let watchPrepared = [];                 // the terms, ready for matching
let storeOk = true;                     // false when this browser blocks storage
let selected = null;
const months = new Map();               // "YYYY-MM" -> Promise<Map<id, item>>

// ---------------------------------------------------------------------------
// Safe DOM helpers
// ---------------------------------------------------------------------------

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function safeUrl(value) {
  try {
    const url = new URL(String(value));
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

function link(href, text) {
  const url = safeUrl(href);
  if (!url) return el("span", null, text);
  const a = el("a", null, text);
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function label(map, key) {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : String(key);
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

function age(iso) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return d < 60 ? `${d} d ago` : new Date(t).toISOString().slice(0, 10);
}

function dateText(iso) {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? "" : new Date(t).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function percent(p) {
  if (typeof p !== "number") return null;
  const v = p * 100;
  return v > 0 && v < 1 ? "<1 %" : `${Math.round(v)} %`;
}

function sevOf(item) {
  return Object.prototype.hasOwnProperty.call(SEV_LABEL, item.sev) ? item.sev : "unrated";
}

function sevBadge(item) {
  const sev = sevOf(item);
  const score = typeof item.score === "number" ? ` ${item.score.toFixed(1)}` : "";
  return el("span", `sev sev-${sev}`, SEV_LABEL[sev] + score);
}

// ---------------------------------------------------------------------------
// Feed
// ---------------------------------------------------------------------------

function renderCard(card) {
  const node = el("article", "card");
  node.setAttribute("role", "listitem");
  node.tabIndex = 0;
  node.dataset.id = card.id;

  const row1 = el("div", "row1");
  row1.append(sevBadge(card), el("span", "type", label(TYPE_LABEL, card.type)));
  // an advisory (Red Hat) is marked exploited when it fixes a flaw that is exploited: say that
  if (card.exploited) row1.append(el("span", "exploited", card.type === "patch" ? "Fixes an exploited flaw" : "Exploited"));
  if (card.fix === true) row1.append(el("span", "pill fix", "Fix available"));
  const hit = watchPrepared.length ? TLFilters.watchHit(card, watchPrepared) : "";
  if (hit) row1.append(el("span", "pill watching", `Watching · ${hit}`));
  const note = TLFilters.plainNote(card.note, SOURCE_LABEL);
  if (note) row1.append(el("span", "pill updated", `Updated · ${note}`));
  node.append(row1);

  // the age of the item itself; an update is said separately, so an old flaw never looks new
  const sources = Array.isArray(card.sources) ? card.sources : [];
  let when = note && age(card.changed) !== age(card.published)
    ? `${age(card.published)} · updated ${age(card.changed)}` : age(card.published);
  if (card.exploited === true && typeof card.exploited_since === "string" && card.exploited_since) {
    when += ` · added to CISA KEV ${age(card.exploited_since)}`;      // why an old flaw is in "newly exploited"
  }
  node.append(el("div", "meta", `${when} · ${sources.length} source${sources.length === 1 ? "" : "s"}`));

  const title = el("div", "title", card.title);
  const firstId = (card.ids || []).find((x) => !String(card.title).includes(x));
  if (firstId) title.append(el("span", "cve", firstId));
  node.append(title);
  // the lead: the AI headline (marked as such), or a news item's first sentence (publish.lead_of)
  if (typeof card.lead === "string" && card.lead) {
    const lead = el("p", "lead");
    if (card.lead_ai === true) {
      const ai = el("span", "ai-mark", "AI");
      ai.title = "Written by an AI model from the source text; it can be wrong. The sources are in the details.";
      lead.append(ai, " ");
    }
    lead.append(card.lead);
    node.append(lead);
  }

  const tags = el("div", "tags");
  // one tag per name, whatever its case ("rejetto" from one source, "Rejetto" from another)
  const seenTag = new Set();
  const tagNames = [...(card.categories || []), ...(card.platforms || []), ...(card.vendors || []), ...(card.products || [])]
    .filter((t) => typeof t === "string" && t && !seenTag.has(t.toLowerCase()) && seenTag.add(t.toLowerCase()));
  for (const v of tagNames.slice(0, 6)) {
    tags.append(el("span", "pill", v));
  }
  const epss = percent(card.epss);
  if (epss) tags.append(el("span", "pill", `EPSS ${epss}`));
  if (tags.childElementCount) node.append(tags);

  const repeats = more.get(card.id);
  if (repeats) node.append(repeatList(repeats));

  node.addEventListener("click", () => select(card, node));
  node.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(card, node); }
  });
  return node;
}

// Briefing order: a small heading where a group starts (filters.js briefingGroup). lastGroup is the
// group of the last card drawn, so a heading is not repeated when "Show more" adds cards.
let briefingNow = 0;
let dataTime = NaN;                     // when index.json was written: "last 7 days" counts from the data, not the device clock

function briefingTime() {
  return Number.isNaN(dataTime) ? Date.now() : dataTime;
}
let lastGroup = null;

// "+ 107 more with this title, same day": opens a short list of the folded cards; each opens its details.
function repeatList(repeats) {
  const box = el("div", "repeats");
  const counts = {};
  for (const r of repeats) counts[sevOf(r)] = (counts[sevOf(r)] || 0) + 1;
  const mix = Object.keys(SEV_LABEL).filter((k) => counts[k]).map((k) => `${counts[k]} ${SEV_LABEL[k].toLowerCase()}`).join(", ");
  const btn = el("button", "repeats-toggle", `+ ${repeats.length} more with this title, same day (${mix})`);
  btn.type = "button";
  btn.setAttribute("aria-expanded", "false");
  const list = el("div", "repeats-list hidden");
  list.setAttribute("role", "list");
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    const open = btn.getAttribute("aria-expanded") !== "true";
    btn.setAttribute("aria-expanded", String(open));
    list.classList.toggle("hidden", !open);
    if (open && !list.childElementCount) {
      for (const r of repeats) list.append(repeatRow(r));
    }
  });
  box.append(btn, list);
  return box;
}

function repeatRow(r) {
  const row = el("button", "repeat");
  row.type = "button";
  row.setAttribute("role", "listitem");
  row.dataset.id = r.id;
  const what = [...(r.ids || []).slice(0, 1), ...(r.products || []).slice(0, 2)].join(" · ");
  row.append(sevBadge(r), el("span", null, what || r.title));
  row.addEventListener("click", (e) => { e.stopPropagation(); select(r, row); });
  return row;
}

function setCards(sorted) {
  const g = TLFilters.group(sorted);
  cards = g.cards;
  more = g.more;
  headOf = new Map();
  for (const [id, list] of more) for (const r of list) headOf.set(r.id, id);
}

function renderMore() {
  const feed = document.getElementById("feed");
  const next = cards.slice(shown, shown + PAGE);
  const frag = document.createDocumentFragment();
  const briefing = document.getElementById("sort").value === "briefing";
  if (shown === 0) lastGroup = null;
  for (const c of next) {
    if (briefing) {
      const g = TLFilters.briefingGroup(c, briefingNow);
      if (g !== lastGroup) {
        const item = el("div", "group-head-item");             // the feed is a list: a heading sits in its own item
        item.setAttribute("role", "listitem");
        item.append(el("h2", "group-head", TLFilters.BRIEFING_GROUPS[g]));
        frag.append(item);
      }
      lastGroup = g;
    }
    frag.append(renderCard(c));
  }
  feed.append(frag);
  shown += next.length;
  document.getElementById("more").classList.toggle("hidden", shown >= cards.length);
  const folded = headOf.size ? ` · ${headOf.size.toLocaleString()} same-day repeats folded` : "";
  document.getElementById("feed-info").textContent =
    `Showing ${shown.toLocaleString()} of ${cards.length.toLocaleString()}${folded}${filterNote}`;
}

// ---------------------------------------------------------------------------
// Filters (logic in filters.js)
// ---------------------------------------------------------------------------

function fillSelect(select, pairs, labels) {
  for (const [value, n] of pairs) {
    const opt = el("option", null, `${labels ? label(labels, value) : value} (${n.toLocaleString()})`);
    opt.value = value;
    select.append(opt);
  }
}

function readFilters(form) {
  return TLFilters.clean({
    q: document.getElementById("search").elements.q.value,
    type: form.elements.type.value,
    sev: [...form.querySelectorAll('input[name="sev"]:checked')].map((i) => i.value),
    exploited: form.elements.exploited.checked,
    platform: form.elements.platform.value,
    source: form.elements.source.value,
    days: form.elements.days.value,
    watch: form.elements.watch.checked,
  });
}

function applyFilters() {
  const form = document.getElementById("filters");
  const f = readFilters(form);
  const t0 = performance.now();
  briefingNow = briefingTime();
  setCards(TLFilters.sort(TLFilters.apply(all, f, undefined, watch.terms), document.getElementById("sort").value,
    { terms: watch.terms, now: briefingNow }));
  const ms = Math.round(performance.now() - t0);
  const filtered = !TLFilters.isEmpty(f);
  const set = [f.type, f.sev.length, f.exploited, f.platform, f.source, f.days, f.watch].filter(Boolean).length;
  document.getElementById("filter-summary").textContent = set ? `Filters (${set} set)` : "Filters";
  filterNote = filtered ? ` · filtered from ${all.length.toLocaleString()} in ${ms} ms` : "";
  document.getElementById("feed-title").textContent = filtered ? "Filtered items"
    : document.getElementById("sort").value === "briefing" ? "Briefing" : "Latest items";
  document.getElementById("feed").replaceChildren();
  shown = 0;
  renderMore();
  if (!cards.length) {
    document.getElementById("feed").append(el("p", "notice", f.watch && !watch.terms.length
      ? "Your watchlist is empty: add a product or keyword under “Watchlist and saved views”."
      : "No items match these filters."));
  }
  markCounters();
}

// Empty the search and every filter without the form's reset event (no second redraw).
function clearControls() {
  const form = document.getElementById("filters");
  for (const sel of form.querySelectorAll("select")) sel.selectedIndex = 0;
  for (const box of form.querySelectorAll('input[type="checkbox"]')) box.checked = false;
  document.getElementById("search").elements.q.value = "";
}

function setupFilters() {
  const form = document.getElementById("filters");
  fillSelect(form.elements.type, TLFilters.choices(all, "type"), TYPE_LABEL);
  fillSelect(form.elements.platform, TLFilters.choices(all, "platforms"));
  fillSelect(form.elements.source, TLFilters.choices(all, "sources"), SOURCE_LABEL);
  form.addEventListener("change", applyFilters);
  document.getElementById("sort").addEventListener("change", applyFilters);
  const search = document.getElementById("search");
  const q = search.elements.q;
  let typing = 0;                                   // search as you type, after a short pause
  q.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(applyFilters, 150); });
  q.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && q.value) { e.stopPropagation(); q.value = ""; applyFilters(); }
  });
  search.addEventListener("submit", (e) => { e.preventDefault(); clearTimeout(typing); applyFilters(); });
  form.addEventListener("submit", (e) => e.preventDefault());
  form.addEventListener("reset", () => { q.value = ""; setTimeout(applyFilters, 0); });   // after the form has cleared
  // phones: the panel starts folded so the feed is visible; "Filters" opens it
  if (window.matchMedia("(max-width: 600px)").matches) document.getElementById("filter-box").open = false;
}

// ---------------------------------------------------------------------------
// Watchlist and saved views (logic and storage in store.js)
// ---------------------------------------------------------------------------

function persist() {
  storeOk = TLStore.save(localStorageOrNull(), watch);        // false when storage is blocked (null throws inside)
  renderWatch();
}

function localStorageOrNull() {
  try { return window.localStorage; } catch { return null; }   // reading the property itself can throw
}

function renderWatch() {
  watchPrepared = TLFilters.prepareTerms(watch.terms);
  const list = document.getElementById("watch-terms");
  list.replaceChildren();
  for (const term of watch.terms) {
    const li = el("li", "pill");
    const n = TLFilters.apply(all, { watch: true }, undefined, [term]).length;
    li.append(el("span", null, `${term} (${n.toLocaleString()})`));
    const rm = el("button", "remove", "×");
    rm.type = "button";
    rm.setAttribute("aria-label", `Stop watching ${term}`);
    rm.addEventListener("click", () => { watch.terms = watch.terms.filter((t) => t !== term); persist(); applyFilters(); });
    li.append(rm);
    list.append(li);
  }
  const views = document.getElementById("views");
  const chosen = views.value;
  views.replaceChildren(el("option", null, watch.views.length ? "Choose a view" : "No saved views yet"));
  views.firstChild.value = "";
  for (const v of watch.views) {
    const opt = el("option", null, v.name);
    opt.value = v.name;
    views.append(opt);
  }
  if (watch.views.some((v) => v.name === chosen)) views.value = chosen;
  document.getElementById("watch-summary").textContent =
    `Watchlist (${watch.terms.length}) and saved views (${watch.views.length})`;
  document.getElementById("store-note").textContent = storeOk
    ? "Kept only in this browser. Nothing is sent anywhere."
    : "This browser blocks storage: the watchlist and views work until you close the page, but are not kept.";
}

function setupWatch() {
  const loaded = TLStore.load(localStorageOrNull(), TLFilters.clean);   // a null store reads as blocked
  watch = loaded.state;
  storeOk = loaded.stored;
  document.getElementById("watch-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = e.target.elements.term;
    const next = TLStore.cleanTerms([...watch.terms, input.value]);
    if (next.length !== watch.terms.length) { watch.terms = next; input.value = ""; persist(); applyFilters(); }
  });
  document.getElementById("view-save").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = e.target.elements.name;
    const name = input.value.replace(/\s+/g, " ").trim().slice(0, TLStore.MAX_NAME);
    if (!name) return;
    const view = { name, filter: readFilters(document.getElementById("filters")), sort: document.getElementById("sort").value };
    watch.views = TLStore.cleanViews(TLStore.putView(watch.views, view), TLFilters.clean);
    input.value = "";
    persist();
    document.getElementById("views").value = name;
  });
  document.getElementById("views").addEventListener("change", (e) => {
    const v = watch.views.find((x) => x.name === e.target.value);
    if (!v) return;
    setControls(v.filter);
    document.getElementById("sort").value = v.sort;
    applyFilters();
  });
  document.getElementById("view-delete").addEventListener("click", () => {
    const name = document.getElementById("views").value;
    if (!name) return;
    watch.views = watch.views.filter((v) => v.name !== name);
    persist();
  });
  renderWatch();
}

// The counters at the top are one-tap filters (plan step 5). Each one is a preset: tapping it
// replaces the search and filters with exactly that preset; tapping the active one clears it.
const PRESETS = [
  { key: "all", text: "all items", filter: {} },
  // "new" = published in the window. For "exploited", also added to CISA KEV in the window
  // (exploited_since), so old CVEs that became exploited this week are counted.
  { key: "today", text: "new in 24 h", filter: { days: 1 } },
  { key: "exploited", text: "exploited, new in 7 d", filter: { exploited: true, days: 7 } },
  { key: "critical", text: "critical, new in 7 d", filter: { sev: ["critical"], days: 7 } },
];

function setControls(preset) {
  clearControls();
  const form = document.getElementById("filters");
  const f = TLFilters.clean(preset);
  for (const name of ["type", "platform", "source"]) {
    const sel = form.elements[name];
    if ([...sel.options].some((o) => o.value === f[name])) sel.value = f[name];   // only values offered
  }
  form.elements.exploited.checked = f.exploited;
  form.elements.watch.checked = f.watch;
  for (const box of form.querySelectorAll('input[name="sev"]')) box.checked = f.sev.includes(box.value);
  if (f.days) form.elements.days.value = String(f.days);
  document.getElementById("search").elements.q.value = f.q;
}

function sameFilter(a, b) {
  return JSON.stringify(TLFilters.clean(a)) === JSON.stringify(TLFilters.clean(b));
}

function markCounters() {
  const now = readFilters(document.getElementById("filters"));
  for (const btn of document.querySelectorAll("#counters .counter")) {
    const preset = PRESETS.find((p) => p.key === btn.dataset.preset);
    btn.setAttribute("aria-pressed", String(Boolean(preset) && preset.key !== "all" && sameFilter(now, preset.filter)));
  }
}

function renderCounters() {
  const box = document.getElementById("counters");
  box.replaceChildren();
  for (const preset of PRESETS) {
    const n = preset.key === "all" ? all.length : TLFilters.apply(all, preset.filter).length;
    const btn = el("button", "counter");
    btn.type = "button";
    btn.dataset.preset = preset.key;
    btn.title = preset.key === "all" ? "Show everything (clear search and filters)" : `Show only: ${preset.text}`;
    btn.append(el("b", null, n.toLocaleString()), el("span", null, preset.text));
    btn.addEventListener("click", () => {
      const active = btn.getAttribute("aria-pressed") === "true";
      setControls(active ? {} : preset.filter);
      applyFilters();
      document.getElementById("feed-title").scrollIntoView({ block: "nearest" });
    });
    box.append(btn);
  }
  markCounters();
}

// ---------------------------------------------------------------------------
// Detail
// ---------------------------------------------------------------------------

// A card's "month" names the file with its full item: "YYYY-MM", or "YYYY-MM-DD" in the phone
// edition (threatlens/phone.py), which splits the items into one small file per day.
function loadMonth(month) {
  if (!/^\d{4}-\d{2}(-\d{2})?$/.test(month)) return Promise.reject(new Error("bad month"));
  if (!months.has(month)) {
    months.set(month, fetch(`${DATA}months/${month}.json`, { cache: "no-cache" })
      .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then((doc) => new Map((doc.items || []).map((i) => [i.id, i])))
      .catch((err) => { months.delete(month); throw err; }));
  }
  return months.get(month);
}

function fact(dl, name, value) {
  if (value === null || value === undefined || value === "" || (Array.isArray(value) && !value.length)) return;
  dl.append(el("dt", null, name));
  const dd = el("dd");
  if (value instanceof Node) dd.append(value); else dd.textContent = Array.isArray(value) ? value.join(", ") : String(value);
  dl.append(dd);
}

// "73 / 100 · severity 30, exploited 25, …" (the parts that count, largest first)
function relevanceText(card) {
  if (!card) return null;
  const r = TLFilters.relevance(card, Date.now(), watchPrepared);
  const names = { severity: "severity", exploited: "exploited", epss: "exploit chance", recent: "recent",
    sources: "sources", watchlist: "watchlist" };
  const parts = Object.entries(r.parts).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `${names[k]} ${Math.round(v)}`);
  return `${r.score} / 100${parts.length ? ` · ${parts.join(", ")}` : ""}`;
}

function renderDetail(card, item) {
  const box = document.getElementById("detail-body");
  box.replaceChildren();
  const it = item || card;

  const row1 = el("div", "row1");
  row1.append(sevBadge(it), el("span", "type", ` ${label(TYPE_LABEL, it.type)}`));
  box.append(row1, el("h2", null, it.title));
  if (it.summary) box.append(el("p", "summary", it.summary));
  if (item) box.append(aiSection(item));

  const dl = el("dl", "facts");
  fact(dl, "Identifiers", it.all_ids || it.ids);
  const extra = (item && item.extra) || {};
  fact(dl, "Severity", severityText(it, extra));
  fact(dl, "CVSS vector", typeof extra.cvss_vector === "string" ? extra.cvss_vector : null);
  fact(dl, "Exploited", it.exploited
    ? (it.type === "patch" ? "This advisory fixes at least one flaw that is known to be exploited"
      : `Yes${it.exploited_since ? ` · CISA KEV since ${it.exploited_since}` : ""}`)
    : "No known exploitation");
  fact(dl, "Exploit chance", percent(it.epss) ? `${percent(it.epss)} in the next 30 days (FIRST EPSS)` : null);
  fact(dl, "Published", dateText(it.published));
  fact(dl, "Relevance", relevanceText(card));
  const note = TLFilters.plainNote(it.note, SOURCE_LABEL);
  fact(dl, "Last change", note ? `${dateText(it.changed)} · ${note}` : null);
  fact(dl, "Category", it.categories);
  fact(dl, "Platform", it.platforms);
  fact(dl, "Vendors", it.all_vendors || it.vendors);
  fact(dl, "Products", (it.all_products || it.products || []).slice(0, 20));
  fact(dl, "Weakness", strList(extra.cwes).slice(0, 10));
  if (extra.kev_ransomware === true) fact(dl, "Ransomware", "Known to be used in ransomware campaigns (CISA)");
  const vendor = TLDetail.vendorFacts(item || {});
  for (const [name, text] of vendor.ratings) fact(dl, name, text);
  if (typeof extra.cve_assigner === "string") fact(dl, "CVE assigned by", extra.cve_assigner);
  fact(dl, "First seen here", dateText(it.first_seen));
  if (extra.kev_due_date) fact(dl, "Due date", `${extra.kev_due_date} (CISA)`);
  for (const [name, text] of vendor.fixes) fact(dl, name, text);
  for (const [name, text] of TLDetail.packageFacts(item || {})) fact(dl, name, text);
  for (const [name, text] of TLDetail.breachFacts(item || {})) fact(dl, name, text);
  const techniques = TLDetail.attackTechniques(item || {});
  if (techniques.length) {
    const list = el("span");
    techniques.forEach((t, i) => {
      if (i) list.append(el("span", null, "; "));
      list.append(link(t.url, t.id), el("span", null, ` ${t.name}${t.tactics.length ? ` (${t.tactics.join(", ")})` : ""}`));
    });
    fact(dl, "ATT&CK techniques", list);
  }
  if (extra.publisher) {
    const credit = el("span", null, `${extra.publisher} · `);
    credit.append(extra.licence_url ? link(extra.licence_url, extra.licence || "licence") : el("span", null, extra.licence || ""));
    fact(dl, "Publisher", credit);
  }
  box.append(dl);

  const links = (item && item.links) || [];
  if (links.length) {
    box.append(el("h3", null, `Sources (${links.length})`));
    const ul = el("ul", "links");
    for (const l of links) {
      const li = el("li");
      li.append(link(l.url, label(SOURCE_LABEL, l.source)));
      if (l.fetched) li.append(el("span", "tiny", ` · fetched ${dateText(l.fetched)}`));
      ul.append(li);
    }
    box.append(ul);
  } else if (!item) {
    box.append(el("p", "tiny", "Loading details…"));
  }

  // References named by the CVE record and by CISA: untrusted, so only http(s) links, capped.
  const refs = [...new Set([...strList(extra.kev_references), ...strList(extra.cve_references)])]
    .map(safeUrl).filter(Boolean);
  if (refs.length) {
    const shownRefs = refs.slice(0, REF_LIMIT);
    box.append(el("h3", null, `References (${refs.length})`));
    const ul = el("ul", "links refs");
    for (const r of shownRefs) {
      const li = el("li");
      li.append(link(r, hostOf(r)), el("span", "tiny ref-path", ` ${shortPath(r)}`));
      ul.append(li);
    }
    box.append(ul);
    if (refs.length > shownRefs.length) box.append(el("p", "tiny", `and ${refs.length - shownRefs.length} more in the CVE record`));
  }
}

// ---------------------------------------------------------------------------
// AI summary and questions (Stage 4). Model text is only ever set as textContent.
// ---------------------------------------------------------------------------

function explanationBox(ai, local, id) {
  const sec = el("div", "ai-text");
  for (const [title, text] of ai.parts) sec.append(el("h4", null, title), el("p", null, text));
  sec.append(el("p", "tiny ai-note",
    `Written by an AI model${ai.model ? ` (${ai.model})` : ""}${ai.created ? ` on ${ai.created}` : ""}` +
    `${local ? ", in your browser with your own model" : ""} from the sources below. ` +
    "It can be wrong: check the sources before acting."));
  if (id) sec.append(ratingRow(id, local ? "browser" : "site", ai.model));
  return sec;
}

// Arabic for a summary (1.2): on request only, with the reader's own model; checked before it is shown.
function arabicBox(item, ai, settings) {
  const box = el("div", "ai-ar-box");
  const btn = el("button", "ai-go ai-ar-go", "العربية");
  btn.type = "button";
  btn.lang = "ar";
  btn.title = "Show this summary in Arabic";
  const msg = el("p", "tiny", "");
  msg.setAttribute("role", "status");
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    msg.textContent = "Translating with your model, then checking terms, facts and meaning. This can take up to a minute…";
    try {
      const ar = await TLAssist.arabic(item, ai, settings);
      const out = el("div", "ai-text ai-ar");
      out.dir = "rtl";
      out.lang = "ar";
      for (const [title, text] of ar.parts) out.append(el("h4", null, title), el("p", null, text));
      const note = el("p", "tiny ai-note",
        `Arabic translation by an AI model (${ar.model}), checked for terms, versions and meaning` +
        `${ar.checkedBy && ar.checkedBy !== "cached" ? ` (${ar.checkedBy})` : ""}. It can be wrong: check the sources before acting.`);
      note.dir = "ltr";
      note.lang = "en";
      out.append(note);
      box.replaceChildren(out);
    } catch (e) {
      msg.textContent = e.message;
      btn.disabled = false;
    }
  });
  box.append(btn, msg);
  return box;
}

// Thumbs up/down, kept in this browser (Export my ratings under "AI assistant").
function ratingRow(id, source, model) {
  const row = el("div", "ai-rate");
  const status = el("span", "tiny", "");
  status.setAttribute("role", "status");
  const why = document.createElement("select");
  why.setAttribute("aria-label", "What was wrong");
  why.append(new Option("What was wrong?", ""));
  for (const [k, text] of TLAssist.REASONS) why.append(new Option(text, k));
  const up = el("button", null, "👍 Right");
  const down = el("button", null, "👎 Not right");
  up.type = down.type = "button";
  function show(r) {
    up.setAttribute("aria-pressed", String(r && r.r === "up"));
    down.setAttribute("aria-pressed", String(r && r.r === "down"));
    why.hidden = !(r && r.r === "down");
    if (r && r.why) why.value = r.why;
    status.textContent = r ? "Saved in this browser." : "";
    refreshRatingCount();
  }
  up.addEventListener("click", () => show(TLAssist.rate(id, { r: "up", source, model })));
  down.addEventListener("click", () => show(TLAssist.rate(id, { r: "down", why: why.value || "other", source, model })));
  why.addEventListener("change", () => show(TLAssist.rate(id, { r: "down", why: why.value || "other", source, model })));
  row.append(el("span", "tiny", "Was this summary right?"), up, down, why, status);
  show(TLAssist.loadRatings()[id] || null);
  return row;
}

function refreshRatingCount() {
  const btn = document.getElementById("ai-export");
  if (btn) btn.textContent = `Export my ratings (${Object.keys(TLAssist.loadRatings()).length})`;
}

function aiSection(item) {
  const sec = el("section", "ai");
  sec.append(el("h3", null, "AI-generated summary"));
  const settings = TLAssist.loadSettings();
  const on = settings.provider !== "off";
  let ai = TLDetail.explanation(item);
  const local = !ai && TLAssist.cached(item.id);
  if (local) ai = local;
  const body = el("div");
  sec.append(body);
  if (ai) {
    body.append(explanationBox(ai, Boolean(local), item.id));
    if (on) body.append(arabicBox(item, ai, settings));
  } else if (on) {
    const btn = el("button", "ai-go", "Explain with my AI model");
    btn.type = "button";
    const btnAr = el("button", "ai-go", "اشرح بالعربية");
    btnAr.type = "button";
    btnAr.lang = "ar";
    btnAr.title = "Explain in Arabic";
    const msg = el("p", "tiny", "");
    msg.setAttribute("role", "status");
    async function go(withArabic) {
      btn.disabled = btnAr.disabled = true;
      msg.textContent = "Asking your model…";
      try {
        ai = await TLAssist.explain(item, settings);
        body.replaceChildren(explanationBox(ai, true, item.id));
        const box = arabicBox(item, ai, settings);
        body.append(box);
        if (withArabic) box.querySelector("button").click();
      } catch (e) {
        msg.textContent = `No summary: ${e.message}`;
        btn.disabled = btnAr.disabled = false;
      }
    }
    btn.addEventListener("click", () => go(false));
    btnAr.addEventListener("click", () => go(true));
    body.append(el("p", "tiny", "No AI summary for this item yet. Your own model can make one, in English or Arabic:"),
      btn, " ", btnAr, msg);
  } else {
    // Summaries come from the reader's own model (1.2): offer it in one tap instead of a dead end.
    const setup = el("button", "ai-go", "Set up AI assistant");
    setup.type = "button";
    setup.addEventListener("click", openAssist);
    body.append(el("p", "tiny", "No AI summary for this item yet. Use your own free AI model to get one, " +
      "in English or Arabic: your own Gemini or Groq key (each person makes their own, free), or a local model."), setup);
  }

  if (on) {
    const form = el("form", "ai-ask");
    form.setAttribute("aria-label", "Ask about this item");
    const label = el("label", null, "Ask about this item");
    const q = document.createElement("textarea");
    q.name = "q";
    q.rows = 2;
    q.maxLength = TLAssist.MAX_QUESTION;
    q.placeholder = "e.g. Explain this as if I were new to security";
    label.append(q);
    const go = el("button", null, "Ask");
    go.type = "submit";
    const answer = el("div", "ai-answer");
    answer.setAttribute("aria-live", "polite");
    form.append(label, go, answer);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      go.disabled = true;
      answer.replaceChildren(el("p", "tiny", "Asking your model…"));
      try {
        const text = await TLAssist.ask(item, ai, q.value, settings);
        answer.replaceChildren(el("p", "ai-reply", text),
          el("p", "tiny ai-note", "AI answer from your own model, not saved. It can be wrong: check the sources."));
      } catch (err) {
        answer.replaceChildren(el("p", "tiny", err.message));
      } finally {
        go.disabled = false;
      }
    });
    sec.append(form);
  }
  return sec;
}

// Opens the "AI assistant" settings and puts the cursor in them (from an item without a summary).
function openAssist() {
  // On a phone the item covers the whole screen (style.css, max-width 900px): close it first,
  // or the settings would open behind it.
  if (getComputedStyle(document.getElementById("detail")).position === "fixed") closeDetail();
  const box = document.getElementById("ai-box");
  box.open = true;
  box.scrollIntoView({ block: "start", behavior: "smooth" });
  const form = document.getElementById("ai-form");
  if (form.elements.provider.value === "off") {
    form.elements.provider.value = "gemini";
    form.elements.provider.dispatchEvent(new Event("change"));
  }
  form.elements.key.focus({ preventScroll: true });
}

function setupAssist() {
  const form = document.getElementById("ai-form");
  const summary = document.getElementById("ai-summary");
  const saved = document.getElementById("ai-saved");
  const NAMES = { off: "off", gemini: "Gemini (your key)", groq: "Groq (your key)", ollama: "local model" };
  const WHERE = { gemini: "From aistudio.google.com", groq: "From console.groq.com (free)" };
  function showFor(provider) {
    for (const box of form.querySelectorAll(".ai-opts")) box.hidden = !box.dataset.for.split(" ").includes(provider);
    form.elements.key.value = "";
    const hint = TLAssist.keyHint(TLAssist.loadKey(provider));
    form.elements.key.placeholder = TLAssist.loadKey(provider) ? `Key saved${hint ? `: ${hint}` : ""} (type to replace)` : (WHERE[provider] || "");
  }
  function show(s) {
    form.elements.provider.value = s.provider;
    form.elements.geminiModel.value = s.geminiModel;
    form.elements.groqModel.value = s.groqModel;
    form.elements.remember.checked = s.remember;
    form.elements.ollamaUrl.value = s.ollamaUrl;
    form.elements.ollamaModel.value = s.ollamaModel;
    showFor(s.provider);
    summary.textContent = `AI assistant: ${NAMES[s.provider]}`;
  }
  form.elements.provider.addEventListener("change", () => showFor(form.elements.provider.value));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const typed = form.elements.key.value.trim();
    const provider = form.elements.provider.value;
    const s = TLAssist.saveSettings({
      provider, geminiModel: form.elements.geminiModel.value.trim(), groqModel: form.elements.groqModel.value.trim(),
      remember: form.elements.remember.checked, ollamaUrl: form.elements.ollamaUrl.value,
      ollamaModel: form.elements.ollamaModel.value.trim(),
    }, typed || TLAssist.loadKey(provider));
    show(s);
    const warn = typed ? TLAssist.keyWarning(provider, typed) : "";
    saved.textContent = warn ? `Saved. ${warn}` : "Saved.";
    if (selected) selected.click();                    // redraw the open item with the new settings
  });
  document.getElementById("ai-export").addEventListener("click", () => {
    const blob = new Blob([TLAssist.exportRatings()], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.rel = "noopener noreferrer";
    a.download = `threatlens-ratings-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  refreshRatingCount();
  document.getElementById("ai-forget").addEventListener("click", () => {
    TLAssist.forgetKey();
    show(TLAssist.loadSettings());
    saved.textContent = "Key forgotten.";
  });
  show(TLAssist.loadSettings());
}

function strList(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
}

function hostOf(url) {
  return new URL(url).hostname.replace(/^www\./, "");
}

function shortPath(url) {
  const u = new URL(url);
  const p = u.pathname + u.search;
  return p.length > 48 ? `${p.slice(0, 45)}…` : p === "/" ? "" : p;
}

// "High 7.5 (vendor)"; without a score, say why: NVD has not scored it (yet).
const NVD_WAITING = {
  Received: "NVD has not analysed it yet",
  "Awaiting Analysis": "awaiting NVD analysis",
  "Undergoing Analysis": "NVD analysis under way",
  Deferred: "NVD deferred it and may never score it",
};
function severityText(it, extra) {
  const word = SEV_LABEL[sevOf(it)];
  if (typeof it.score === "number") {
    return `${word} ${it.score.toFixed(1)}${it.origin ? ` (${it.origin === "nvd" ? "NVD" : "vendor"})` : ""}`;
  }
  const why = Object.prototype.hasOwnProperty.call(NVD_WAITING, extra.nvd_status) ? NVD_WAITING[extra.nvd_status] : null;
  return why ? `${word} · no score yet: ${why}` : word;
}

function select(card, node) {
  if (selected) selected.classList.remove("selected");
  selected = node;
  node.classList.add("selected");
  history.replaceState(null, "", `#item=${encodeURIComponent(card.id)}`);  // a link to this item
  const detail = document.getElementById("detail");
  detail.classList.add("open");      // on phones the details cover the screen until "Back to feed"
  detail.scrollTop = 0;
  renderDetail(card, null);
  loadMonth(card.month)
    .then((m) => { if (selected === node) renderDetail(card, m.get(card.id) || null); })
    .catch(() => {
      if (selected !== node) return;
      document.getElementById("detail-body").append(el("p", "notice", "The full details could not be loaded."));
    });
}

// ---------------------------------------------------------------------------
// Status footer
// ---------------------------------------------------------------------------

function renderStatus(status) {
  const box = document.getElementById("status");
  box.replaceChildren();
  if (!status) { box.append(el("span", null, "Status not available")); return; }
  box.append(el("span", null, `Data written ${age(status.generated)}`));
  for (const s of status.sources || []) {
    const state = s.failures > 0 ? "bad" : s.last_success ? "" : "idle";
    const st = el("span", `st ${state}`.trim());
    st.append(el("i"), el("span", null, label(SOURCE_LABEL, s.source)));
    st.title = s.failures > 0
      ? `${s.failures} failed run(s): ${s.error || "error"}`
      : s.last_success ? `last success ${dateText(s.last_success)}` : "not run yet";
    box.append(st);
  }
  if (typeof status.db_bytes === "number") box.append(el("span", "tiny", `database ${(status.db_bytes / 1e6).toFixed(0)} MB`));
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

// "#item=<id>" opens that item. The id is only compared with the ids in index.json, never inserted anywhere.
function openFromAddress() {
  const m = /^#item=(.+)$/.exec(location.hash);
  if (!m) return;
  let id;
  try { id = decodeURIComponent(m[1]); } catch { return; }
  const find = () => cards.findIndex((c) => c.id === (headOf.get(id) || id));
  let pos = find();
  if (pos < 0 && all.some((c) => c.id === id)) {
    clearControls();                                                    // the item is hidden by a filter or search
    applyFilters();
    pos = find();
  }
  if (pos < 0) return;
  while (shown <= pos) renderMore();
  const node = [...document.querySelectorAll("#feed .card")].find((n) => n.dataset.id === cards[pos].id);
  if (!node) return;
  if (cards[pos].id === id) { select(cards[pos], node); node.scrollIntoView({ block: "center" }); return; }
  const toggle = node.querySelector(".repeats-toggle");                 // a folded repeat: open its list
  if (toggle && toggle.getAttribute("aria-expanded") !== "true") toggle.click();
  const row = [...node.querySelectorAll(".repeat")].find((n) => n.dataset.id === id);
  const card = (more.get(cards[pos].id) || []).find((c) => c.id === id);
  if (row && card) { select(card, row); row.scrollIntoView({ block: "center" }); }
}

async function getJson(path) {
  const r = await fetch(DATA + path, { cache: "no-cache" });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}

function closeDetail() {
  document.getElementById("detail").classList.remove("open");
  if (selected) selected.focus({ preventScroll: true });
}

async function start() {
  document.getElementById("more").addEventListener("click", renderMore);
  document.getElementById("close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDetail(); });
  getJson("status.json").then(renderStatus).catch(() => renderStatus(null));
  let index;
  try {
    index = await getJson("index.json");
  } catch (err) {
    document.getElementById("feed").append(el("p", "notice",
      "No feed data found. Export it first: python -m threatlens.publish --dir site/data"));
    return;
  }
  all = TLFilters.prepare(Array.isArray(index.items) ? index.items : []);
  const ed = index.edition;
  if (ed && ed.name === "phone" && Number.isInteger(ed.days)) {
    const note = el("p", "tiny edition", `Phone edition: items from the last ${ed.days} days and every exploited flaw.`);
    document.querySelector(".feed-head").after(note);
  }
  dataTime = Date.parse(index.generated);
  briefingNow = briefingTime();
  setCards(TLFilters.sort(all, document.getElementById("sort").value, { now: briefingNow }));   // the first view too
  setupWatch();
  setupAssist();
  setupFilters();
  renderCounters();
  renderMore();
  openFromAddress();
  window.addEventListener("hashchange", openFromAddress);              // a pasted or edited #item= link
  if ("IntersectionObserver" in window) {
    new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting) && shown < cards.length) renderMore();
    }, { rootMargin: "600px" }).observe(document.getElementById("sentinel"));
  }
}

document.addEventListener("DOMContentLoaded", start);
