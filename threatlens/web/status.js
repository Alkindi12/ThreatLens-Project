// ThreatLens status page (2026-11-22, Stage 2 plan step 0).
//
// Reads only data/status.json, which every hourly run already writes: no keys, no logins,
// nothing from Neon, Cloudflare or GitHub directly. A missing hourly run shows up here as a
// stale "last update" and a low run count, whichever service failed.
//
// Security rules are the feed page's (issue #37): every value from the data file is
// untrusted and only ever set with textContent; no inline code, no outside resources.
"use strict";

const DATA = "data/";
const REFRESH_MS = 5 * 60 * 1000;
const EXPECTED_RUNS_24H = 24;            // hourly at :07 (Cloudflare Worker cron, GitHub schedule as spare)
const NEON_STORAGE_BYTES = 1e9;          // Neon Free: 1 GB per project

const SOURCE_LABEL = {
  cisa_kev: "CISA KEV", cve_program: "CVE Program", nvd: "NVD", epss: "FIRST EPSS", msrc: "Microsoft MSRC",
  redhat: "Red Hat", cisco: "Cisco PSIRT", ghsa: "GitHub advisories", ubuntu: "Ubuntu USN", cert_eu: "CERT-EU", hibp: "Have I Been Pwned", ncsc: "NCSC", cisa_news: "CISA news", cisa_advisories: "CISA advisories", cisa_ics: "CISA ICS advisories",
};
// Fixed links. The one exception is the GitHub Actions link: its repository comes from
// status.json "repo" (this copy's $GITHUB_REPOSITORY) and is used only if it matches REPO_RE,
// so a fork links to its own runs and nothing else can be smuggled into the address.
const REPO_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.)[A-Za-z0-9._-]{1,100}$/;
const ACTIONS_NOTE = "every run, its log and result";
const CONSOLES = [
  ["Cloudflare", "https://dash.cloudflare.com/",
    "Workers & Pages → threatlens-trigger → Observability (times in your browser's zone)"],
  ["Neon", "https://console.neon.tech/", "real compute, storage and data-out use"],
];
const LEVEL_TEXT = { ok: "OK", warn: "Look", bad: "Problem" };
const RANK = { ok: 0, warn: 1, bad: 2 };

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function label(map, key) {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : String(key);
}

function num(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function minutesSince(iso) {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.max(0, (Date.now() - t) / 60000);
}

function age(iso) {
  const m = minutesSince(iso);
  if (m === null) return "never";
  if (m < 60) return `${Math.max(1, Math.round(m))} min ago`;
  if (m < 1440) return `${Math.round(m / 60)} h ago`;
  return `${Math.round(m / 1440)} d ago`;
}

function dateText(iso) {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? "" : new Date(t).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function pct(share) {
  const v = num(share);
  return v === null ? "?" : `${Math.round(v * 100)} %`;
}

function mb(bytes) {
  const v = num(bytes);
  return v === null ? "?" : `${Math.round(v / 1e6).toLocaleString()} MB`;
}

// level: lower is better; [okUpTo, warnUpTo]
function levelAbove(value, okUpTo, warnUpTo) {
  if (value === null) return "warn";
  return value <= okUpTo ? "ok" : value <= warnUpTo ? "warn" : "bad";
}

// level: higher is better; [okFrom, warnFrom]
function levelBelow(value, okFrom, warnFrom) {
  if (value === null) return "warn";
  return value >= okFrom ? "ok" : value >= warnFrom ? "warn" : "bad";
}

// ---------------------------------------------------------------------------
// Checks: each is { level, name, text }
// ---------------------------------------------------------------------------

function checksFor(status) {
  const checks = [];
  const metrics = status.metrics || {};
  const run = status.run || {};

  const fresh = minutesSince(status.generated);
  checks.push({
    level: levelAbove(fresh, 90, 180), name: "Last update",
    text: fresh === null ? "No update time in the status file." : `Data written ${age(status.generated)} (expected every hour).`,
  });

  const runs = num(metrics.runs_24h);
  checks.push({
    level: levelBelow(runs, EXPECTED_RUNS_24H - 2, EXPECTED_RUNS_24H - 6), name: "Hourly runs",
    text: runs === null ? "Run count not available." : `${runs} of ${EXPECTED_RUNS_24H} runs in the last 24 hours.`,
  });

  const rate = num(metrics.success_rate_24h);
  checks.push({
    level: levelBelow(rate, 0.95, 0.8), name: "Run success",
    text: rate === null ? "No runs in the last 24 hours." : `${Math.round(rate * 100)} % of the last 24 hours' runs succeeded.`,
  });

  const result = String(run.result || "");
  checks.push({
    level: result === "ok" ? "ok" : result === "partial" ? "warn" : "bad", name: "Last run",
    text: result ? `Result "${result}", ${dateText(run.finished || run.started)}.` : "No run recorded.",
  });

  const failing = (status.sources || []).filter((s) => (num(s.failures) || 0) > 0);
  checks.push({
    level: failing.length === 0 ? "ok" : failing.some((s) => s.failures >= 2) ? "bad" : "warn",
    name: "Sources",
    text: failing.length === 0
      ? `All ${(status.sources || []).length} sources succeeded on their last run.`
      : `Failing: ${failing.map((s) => label(SOURCE_LABEL, s.source)).join(", ")}.`,
  });

  const shares = metrics.budget_share || {};
  const over = Object.keys(shares).filter((k) => (num(shares[k]) || 0) > 0.7);
  checks.push({
    level: over.length === 0 ? "ok" : over.some((k) => shares[k] > 0.9) ? "bad" : "warn",
    name: "Free plans",
    text: over.length === 0
      ? "Every budget is under 70 % of its free limit."
      : `Over 70 %: ${over.map((k) => `${k} ${pct(shares[k])}`).join(", ")}.`,
  });
  return checks;
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

function renderVerdict(checks) {
  const box = document.getElementById("verdict");
  box.replaceChildren();
  const worst = checks.reduce((w, c) => (RANK[c.level] > RANK[w] ? c.level : w), "ok");
  box.className = `verdict lvl-${worst}`;
  const notOk = checks.filter((c) => c.level !== "ok");
  box.append(el("b", null, worst === "ok" ? "All OK" : worst === "warn" ? "Needs a look" : "Problem"));
  box.append(el("span", null, notOk.length ? notOk.map((c) => c.name).join(" · ") : "Every check below is green."));
}

function tile(value, text, level) {
  const t = el("div", `tile${level ? ` lvl-${level}` : ""}`);
  t.append(el("b", null, value), el("span", null, text));
  return t;
}

function renderTiles(status) {
  const metrics = status.metrics || {};
  const run = status.run || {};
  const box = document.getElementById("tiles");
  box.replaceChildren(
    tile(age(status.generated), "last update"),
    tile(`${num(metrics.runs_24h) ?? "?"} / ${EXPECTED_RUNS_24H}`, "runs in 24 h"),
    tile(num(metrics.items) === null ? "?" : metrics.items.toLocaleString(), "items stored"),
    tile(mb(status.db_bytes), `database (${pct((num(status.db_bytes) || 0) / NEON_STORAGE_BYTES)} of 1 GB)`),
    tile(num(run.duration_s) === null ? "?" : `${Math.round(run.duration_s)} s`, "last run took"),
    tile(`+${num(run.added) ?? 0} / ~${num(run.updated) ?? 0}`, "added / updated"),
  );
}

function renderChecks(checks) {
  const ul = document.getElementById("checks");
  ul.replaceChildren();
  for (const c of checks) {
    const li = el("li", `lvl-${c.level}`);
    li.append(el("span", "badge", LEVEL_TEXT[c.level]), el("b", null, c.name), el("span", null, c.text));
    ul.append(li);
  }
}

function renderSources(status) {
  const body = document.getElementById("sources");
  body.replaceChildren();
  const rows = [...(status.sources || [])].sort((a, b) => (num(b.failures) || 0) - (num(a.failures) || 0));
  for (const s of rows) {
    const failures = num(s.failures) || 0;
    const tr = el("tr", failures ? `lvl-${failures >= 2 ? "bad" : "warn"}` : null);
    const name = el("td");
    name.append(el("i", "dot"), el("span", null, label(SOURCE_LABEL, s.source)));
    const last = el("td", null, age(s.last_success));
    last.title = dateText(s.last_success);
    tr.append(name, last, el("td", null, failures), el("td", "err", s.error || "—"));
    body.append(tr);
  }
}

function renderBudget(status) {
  const box = document.getElementById("budget");
  box.replaceChildren();
  const shares = (status.metrics || {}).budget_share || {};
  for (const name of Object.keys(shares)) {
    const share = num(shares[name]);
    const level = levelAbove(share, 0.7, 0.9);
    const row = el("div", `bar-row lvl-${level}`);
    const bar = el("div", "bar");
    const fill = el("div", "fill");
    fill.style.width = `${Math.min(100, Math.max(0, (share || 0) * 100))}%`;
    bar.append(fill);
    row.append(el("span", "bar-name", name), bar, el("span", "bar-pct", pct(share)));
    box.append(row);
  }
}

// ---------------------------------------------------------------------------
// Graphs (SVG built node by node; values only ever become numbers, text via textContent)
// ---------------------------------------------------------------------------

const SVG_NS = "http://www.w3.org/2000/svg";
const W = 640, H = 170, PAD_L = 46, PAD_R = 10, PAD_T = 12, PAD_B = 26;
const NEON_DATA_OUT_DAY = 5e9 / 30;          // Neon Free: 5 GB a month
const HOUR_MS = 3600 * 1000;

function svg(tag, attrs, text) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function chartFrame(title, note) {
  const fig = el("figure", "graph");
  fig.append(el("figcaption", null, title));
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": title });
  fig.append(root);
  if (note) fig.append(el("div", "tiny", note));
  return { fig, root };
}

function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

function yAxis(root, max, fmt) {
  const plotH = H - PAD_T - PAD_B;
  for (const f of [0, 0.5, 1]) {
    const y = PAD_T + plotH * (1 - f);
    root.append(svg("line", { x1: PAD_L, x2: W - PAD_R, y1: y, y2: y, class: "grid" }));
    root.append(svg("text", { x: PAD_L - 6, y: y + 4, "text-anchor": "end", class: "axis" }, fmt(max * f)));
  }
}

function refLine(root, value, max, text) {
  if (!(value > 0) || value > max) return;
  const y = PAD_T + (H - PAD_T - PAD_B) * (1 - value / max);
  root.append(svg("line", { x1: PAD_L, x2: W - PAD_R, y1: y, y2: y, class: "ref" }));
  root.append(svg("text", { x: W - PAD_R, y: y - 4, "text-anchor": "end", class: "ref-label" }, text));
}

// bars: [{ label, value, title, cls }]
function barChart(title, bars, { fmt, max, ref, note } = {}) {
  const { fig, root } = chartFrame(title, note);
  const top = niceMax(Math.max(max || 0, ref ? ref.value * 1.15 : 0, ...bars.map((b) => b.value)));
  yAxis(root, top, fmt);
  const plotW = W - PAD_L - PAD_R, plotH = H - PAD_T - PAD_B;
  const step = plotW / Math.max(1, bars.length), bw = Math.max(2, step * 0.7);
  bars.forEach((b, i) => {
    const h = top ? plotH * Math.min(1, b.value / top) : 0;
    const x = PAD_L + i * step + (step - bw) / 2;
    const rect = svg("rect", { x, y: PAD_T + plotH - h, width: bw, height: Math.max(h, b.value > 0 ? 1 : 0),
      rx: 2, class: `col ${b.cls || ""}`.trim() });
    rect.append(svg("title", {}, b.title));
    root.append(rect);
    if (b.label) root.append(svg("text", { x: x + bw / 2, y: H - 8, "text-anchor": "middle", class: "axis" }, b.label));
  });
  if (ref) refLine(root, ref.value, top, ref.label);
  return fig;
}

function localHour(t) {
  return new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function dayLabel(day) {          // "2026-11-22" -> "22 Nov"
  const t = Date.parse(`${day}T00:00:00Z`);
  return Number.isNaN(t) ? "" : new Date(t).toLocaleDateString([], { day: "numeric", month: "short", timeZone: "UTC" });
}

// One slot per hour for the last `hours` hours: the run that started in it, or a gap.
function hourlyStrip(hist) {
  const hours = num(hist.hours) || 48;
  const end = Math.floor(Date.now() / HOUR_MS) * HOUR_MS + HOUR_MS;      // end of the current hour
  const slots = Array.from({ length: hours }, (_, i) => ({ t: end - (hours - i) * HOUR_MS, run: null }));
  for (const r of hist.runs || []) {
    const t = Date.parse(r.started);
    if (Number.isNaN(t)) continue;
    const i = Math.floor((t - (end - hours * HOUR_MS)) / HOUR_MS);
    if (i >= 0 && i < hours) {
      const prev = slots[i].run;          // keep the worst result if two runs share an hour
      if (!prev || RANK[resultLevel(r.result)] > RANK[resultLevel(prev.result)]) slots[i].run = r;
    }
  }
  const ran = slots.filter((s) => s.run).length;
  const bars = slots.map((s, i) => {
    const level = s.run ? resultLevel(s.run.result) : "gap";
    return {
      value: s.run ? 1 : 0.3, cls: `slot-${level}`,
      label: i % 6 === 0 ? localHour(s.t) : "",
      title: s.run
        ? `${localHour(s.t)}: ${s.run.result}, ${num(s.run.duration_s) ?? "?"} s, +${num(s.run.added) ?? 0} new`
        : `${localHour(s.t)}: no run`,
    };
  });
  return barChart(`Hourly runs, last ${hours} hours: ${ran} of ${hours} ran`, bars,
    { fmt: () => "", max: 1, note: "Green ran fine · amber partial · red failed · grey no run in that hour." });
}

function resultLevel(result) {
  return result === "ok" ? "ok" : result === "partial" ? "warn" : "bad";
}

// Fill missing days with zero so gaps show.
function lastDays(hist) {
  const n = num(hist.days_back) || 14;
  const byDay = new Map((hist.days || []).map((d) => [String(d.day), d]));
  const today = new Date(); today.setUTCHours(0, 0, 0, 0);
  return Array.from({ length: n }, (_, i) => {
    const day = new Date(today.getTime() - (n - 1 - i) * 86400000).toISOString().slice(0, 10);
    return byDay.get(day) || { day, runs: 0, added: 0, updated: 0, db_bytes: null, data_out_bytes: 0 };
  });
}

function renderGraphs(status) {
  const box = document.getElementById("graphs");
  box.replaceChildren();
  const hist = status.history;
  if (!hist || typeof hist !== "object") {
    box.append(el("p", "muted",
      "Graphs appear once the hourly run publishes its history."));
    return;
  }
  const days = lastDays(hist);
  const every = Math.ceil(days.length / 7);
  const lbl = (d, i) => (i % every === 0 ? dayLabel(d.day) : "");
  box.append(
    hourlyStrip(hist),
    barChart("Runs per day (target 24)", days.map((d, i) => ({
      value: num(d.runs) || 0, label: lbl(d, i), cls: (num(d.failed) || 0) > 0 ? "col-bad" : "",
      title: `${d.day}: ${num(d.runs) || 0} runs, ${num(d.failed) || 0} failed`,
    })), { fmt: (v) => Math.round(v), ref: { value: 24, label: "24 a day" } }),
    barChart("New items per day", days.map((d, i) => ({
      value: num(d.added) || 0, label: lbl(d, i),
      title: `${d.day}: ${(num(d.added) || 0).toLocaleString()} new, ${(num(d.updated) || 0).toLocaleString()} updated`,
    })), { fmt: (v) => Math.round(v).toLocaleString() }),
    barChart("Database size (Neon limit 1 GB)", days.map((d, i) => ({
      value: (num(d.db_bytes) || 0) / 1e6, label: lbl(d, i), cls: d.db_bytes === null ? "col-none" : "",
      title: `${d.day}: ${d.db_bytes === null ? "no reading" : mb(d.db_bytes)}`,
    })), { fmt: (v) => (v >= 1000 ? `${v / 1000} GB` : `${Math.round(v)} MB`), max: 1000,
      ref: { value: 700, label: "70 %: retention starts" } }),
    barChart("Neon data out per day (estimate)", days.map((d, i) => ({
      value: (num(d.data_out_bytes) || 0) / 1e6, label: lbl(d, i),
      cls: (num(d.data_out_bytes) || 0) > NEON_DATA_OUT_DAY ? "col-bad" : "",
      title: `${d.day}: ${mb(d.data_out_bytes)} (free share ${mb(NEON_DATA_OUT_DAY)} a day)`,
    })), { fmt: (v) => `${Math.round(v)} MB`, ref: { value: NEON_DATA_OUT_DAY / 1e6, label: "free plan / 30" } }),
  );
}

function render(status) {
  const checks = checksFor(status);
  renderVerdict(checks);
  renderTiles(status);
  renderGraphs(status);
  renderChecks(checks);
  renderSources(status);
  renderBudget(status);
  document.getElementById("generated").textContent =
    `Status file written ${dateText(status.generated)} · this page re-reads it every 5 minutes.`;
}

function renderMissing(err) {
  const box = document.getElementById("verdict");
  box.className = "verdict lvl-bad";
  box.replaceChildren(el("b", null, "Status not available"),
    el("span", null, `data/status.json could not be read (${err.message}).`));
}

function renderConsoles(repo) {
  const ul = document.getElementById("consoles");
  const actions = typeof repo === "string" && REPO_RE.test(repo)
    ? [["GitHub Actions", `https://github.com/${repo}/actions`, ACTIONS_NOTE]] : [];
  ul.replaceChildren();
  if (!actions.length) {
    const li = el("li", null, "GitHub Actions");
    li.append(el("span", "tiny", " (repository not known: status.json has no \"repo\")"));
    ul.append(li);
  }
  for (const [name, href, note] of [...actions, ...CONSOLES]) {
    const a = el("a", null, name);
    a.href = href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    const li = el("li");
    li.append(a, el("span", "tiny", ` ${note}`));
    ul.append(li);
  }
}

let last = null;
let consolesFor;                         // the repo the console links were last drawn for

async function load() {
  try {
    const r = await fetch(`${DATA}status.json`, { cache: "no-cache" });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    last = await r.json();
    const repo = last && typeof last.repo === "string" ? last.repo : null;
    if (repo !== consolesFor) { consolesFor = repo; renderConsoles(repo); }
    render(last);
  } catch (err) {
    if (consolesFor === undefined) { consolesFor = null; renderConsoles(null); }
    renderMissing(err);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  load();
  setInterval(load, REFRESH_MS);
  setInterval(() => { if (last) render(last); }, 60 * 1000);   // keep "x min ago" current
});
