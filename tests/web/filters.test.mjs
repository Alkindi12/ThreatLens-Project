// node --test tests/web/*.test.mjs   (no packages needed)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const ctx = {};
vm.runInNewContext(readFileSync(new URL("../../threatlens/web/filters.js", import.meta.url), "utf8"), ctx);
const F = ctx.TLFilters;

const NOW = Date.parse("2026-11-23T12:00:00Z");
const ago = (d) => new Date(NOW - d * 86400000).toISOString();
const cards = () => F.prepare([
  { id: "a", type: "vulnerability", sev: "critical", exploited: true, platforms: ["Windows"], sources: ["cisa_kev", "nvd"], published: ago(0.5) },
  { id: "b", type: "vulnerability", sev: "high", exploited: false, platforms: ["Linux"], sources: ["nvd"], published: ago(3) },
  { id: "c", type: "news", sev: "unrated", exploited: false, platforms: [], sources: ["ncsc"], published: ago(20) },
  { id: "d", type: "patch", sev: "weird", exploited: "yes", platforms: null, sources: "msrc", published: "not a date" },
]);
const ids = (r) => r.map((c) => c.id).join("");

test("no filter returns every card, in order, as a copy", () => {
  const all = cards();
  const r = F.apply(all, F.emptyFilter(), NOW);
  assert.equal(ids(r), "abcd");
  assert.notEqual(r, all);
});

test("each filter alone", () => {
  const all = cards();
  assert.equal(ids(F.apply(all, { type: "vulnerability" }, NOW)), "ab");
  assert.equal(ids(F.apply(all, { sev: ["critical", "unrated"] }, NOW)), "acd", "unknown severity counts as unrated");
  assert.equal(ids(F.apply(all, { exploited: true }, NOW)), "a", "only a real true counts");
  assert.equal(ids(F.apply(all, { platform: "Linux" }, NOW)), "b");
  assert.equal(ids(F.apply(all, { source: "nvd" }, NOW)), "ab");
  assert.equal(ids(F.apply(all, { source: "msrc" }, NOW)), "", "a non-list field never matches");
  assert.equal(ids(F.apply(all, { days: 1 }, NOW)), "a");
  assert.equal(ids(F.apply(all, { days: 7 }, NOW)), "ab", "an unreadable date never passes a time filter");
  assert.equal(ids(F.apply(all, { days: 30 }, NOW)), "abc");
});

test("filters combine with AND", () => {
  assert.equal(ids(F.apply(cards(), { type: "vulnerability", sev: ["high"], days: 7 }, NOW)), "b");
  assert.equal(ids(F.apply(cards(), { exploited: true, platform: "Linux" }, NOW)), "");
});

test("exploited + days also counts items added to CISA KEV in those days (exploited_since)", () => {
  const all = F.prepare([
    { id: "new", exploited: true, published: ago(2) },
    { id: "kev", exploited: true, published: ago(900), exploited_since: ago(3).slice(0, 10) },
    { id: "oldkev", exploited: true, published: ago(900), exploited_since: ago(40).slice(0, 10) },
    { id: "nodate", exploited: true, published: ago(900) },
    { id: "bad", exploited: true, published: ago(900), exploited_since: "soon" },
    { id: "notexp", exploited: false, published: ago(900), exploited_since: ago(1).slice(0, 10) },
  ]);
  assert.equal(F.apply(all, { exploited: true, days: 7 }, NOW).map((c) => c.id).join(","), "new,kev");
  assert.equal(F.apply(all, { exploited: true, days: 90 }, NOW).map((c) => c.id).join(","), "new,kev,oldkev");
  assert.equal(F.apply(all, { days: 7 }, NOW).map((c) => c.id).join(","), "new", "without exploited: published only");
});

test("clean drops unknown keys and values", () => {
  const f = F.clean({ type: 5, sev: ["critical", "<img>", "high"], exploited: "true", days: 3, evil: 1, platform: "x".repeat(500) });
  assert.deepEqual(JSON.parse(JSON.stringify(f)), { q: "", type: "", sev: ["critical", "high"], exploited: false, watch: false, platform: "x".repeat(128), source: "", days: 0 });
  assert.ok(F.isEmpty(F.clean(null)));
  assert.equal(F.clean({ days: "7" }).days, 7, "form values arrive as text");
});

test("choices count values, most common first, strings only", () => {
  const r = F.choices(cards(), "sources");
  assert.deepEqual(JSON.parse(JSON.stringify(r)), [["nvd", 2], ["cisa_kev", 1], ["msrc", 1], ["ncsc", 1]]);
  assert.deepEqual(JSON.parse(JSON.stringify(F.choices([{ type: 1 }, { type: "" }, {}], "type"))), []);
});

test("speed: any combination on 150,000 cards in well under a second (gate G2)", () => {
  const types = ["vulnerability", "news", "patch"], sevs = F.SEVERITIES, plats = ["Windows", "Linux", "macOS"];
  const big = F.prepare(Array.from({ length: 150000 }, (_, i) => ({
    id: String(i), type: types[i % 3], sev: sevs[i % 5], exploited: i % 50 === 0,
    platforms: [plats[i % 3]], sources: ["nvd", "epss"], published: ago(i % 120),
  })));
  const t0 = performance.now();
  for (const f of [{ sev: ["critical"] }, { platform: "Windows", days: 7 }, { exploited: true, type: "vulnerability" },
    { source: "nvd", sev: ["high", "medium"], days: 30, platform: "Linux" }]) F.apply(big, f, NOW);
  const ms = (performance.now() - t0) / 4;
  assert.ok(ms < 250, `average ${ms.toFixed(1)} ms`);
});

const searchCards = () => F.prepare([
  { id: "ws", title: "Windows Server 2022 remote code execution", ids: ["CVE-2026-1111"], products: ["Windows Server 2022"], vendors: ["Microsoft"], published: ago(1) },
  { id: "w10", title: "Windows 10 kernel flaw", ids: ["CVE-2026-2222"], products: ["Windows 10"], vendors: ["Microsoft"], published: ago(1) },
  { id: "cis", title: "IOS XE web UI privilege escalation", ids: ["CVE-2026-3333"], products: ["IOS XE"], vendors: ["Cisco"], published: ago(1) },
  { id: "srv", title: "Generic server bug", ids: ["CVE-2026-4444"], products: ["Zürich Gateway"], vendors: ["Acme"], published: ago(1) },
  { id: "bad", title: 42, ids: "CVE-2026-5555", products: [null, 7], vendors: null, published: ago(1) },
]);

test('search: "Windows Server" and "Cisco" return the right items (plan step 3)', () => {
  const all = searchCards();
  assert.equal(F.apply(all, { q: "Windows Server" }, NOW).map((c) => c.id).join(","), "ws");
  assert.equal(F.apply(all, { q: "cisco" }, NOW).map((c) => c.id).join(","), "cis", "vendor, any case");
  assert.equal(F.apply(all, { q: "  windows   " }, NOW).map((c) => c.id).join(","), "ws,w10");
});

test("search: identifiers, accents, AND of words, no match across fields", () => {
  const all = searchCards();
  assert.equal(ids(F.apply(all, { q: "cve-2026-3333" }, NOW)), "cis");
  assert.equal(ids(F.apply(all, { q: "zurich" }, NOW)), "srv", "accents folded");
  assert.equal(ids(F.apply(all, { q: "microsoft kernel" }, NOW)), "w10", "every word must appear");
  assert.equal(ids(F.apply(all, { q: "2022 microsoft" }, NOW)), "ws");
  assert.equal(ids(F.apply(all, { q: "xe\ncisco" }, NOW)), "cis", "whitespace in the query is one space");
  assert.equal(ids(F.apply(all, { q: "server\nmicrosoft" }, NOW)), "ws");
  assert.equal(ids(F.apply(all, { q: "CVE-2026-5555" }, NOW)), "", "a non-list field is not searched");
  assert.equal(ids(F.apply(all, { q: "nothing like this" }, NOW)), "");
});

test("search combines with the other filters and is cleaned", () => {
  const all = searchCards();
  all[0].sev = "critical";
  assert.equal(ids(F.apply(all, { q: "windows", sev: ["critical"] }, NOW)), "ws");
  assert.equal(F.clean({ q: "a".repeat(500) }).q.length, 200);
  assert.equal(F.clean({ q: 5 }).q, "");
  assert.ok(!F.isEmpty(F.clean({ q: "x" })));
});

test("speed: search on 150,000 cards stays well under a second", () => {
  const big = F.prepare(Array.from({ length: 150000 }, (_, i) => ({
    id: String(i), title: `Item ${i} in product ${i % 997}`, ids: [`CVE-2026-${i}`], products: [`Product ${i % 997}`],
    vendors: [i % 7 ? "Acme" : "Cisco"], published: ago(i % 120),
  })));
  const t0 = performance.now();
  for (const q of ["cisco", "product 42", "cve-2026-1499", "no such words here"]) F.apply(big, { q }, NOW);
  const ms = (performance.now() - t0) / 4;
  assert.ok(ms < 250, `average ${ms.toFixed(1)} ms`);
});

const sortCards = () => F.prepare([
  { id: "a", sev: "high", score: 7.5, exploited: false, epss: 0.1, published: ago(5) },
  { id: "b", sev: "critical", score: null, exploited: true, epss: 0.02, published: ago(1) },
  { id: "c", sev: "critical", score: 9.8, exploited: false, epss: null, published: ago(30) },
  { id: "d", sev: "high", score: null, exploited: true, epss: 0.5, published: "bad" },
  { id: "e", sev: "unrated", score: null, exploited: false, published: ago(2) },
]);

test("sort orders are stable and keep the file order on ties", () => {
  const all = sortCards();
  assert.equal(ids(F.sort(all, "changed")), "beacd", "no visible change: newest published first");
  assert.equal(ids(F.sort(all, "published")), "beacd", "newest first, unreadable date last");
  assert.equal(ids(F.sort(all, "severity")), "cabde", "score first, then the severity word");
  assert.equal(ids(F.sort(all, "exploited")), "bdcae", "exploited first, most severe first among them");
  assert.equal(ids(F.sort(all, "epss")), "dabce", "no score last, ties in file order");
  assert.equal(ids(F.sort(all, "<script>")), "beacd", "unknown key = latest change");
  assert.equal(ids(all), "abcde", "the input is not changed");
});

test("speed: sorting 150,000 cards stays under half a second", () => {
  const big = F.prepare(Array.from({ length: 150000 }, (_, i) => ({
    id: String(i), sev: F.SEVERITIES[i % 5], score: i % 3 ? (i % 100) / 10 : null, exploited: i % 40 === 0,
    epss: (i % 1000) / 1000, published: ago(i % 120),
  })));
  for (const k of ["briefing", "changed", "published", "severity", "exploited", "epss", "relevance"]) {
    const t0 = performance.now();
    F.sort(big, k, { now: NOW, terms: ["windows server", "cisco"] });
    const ms = performance.now() - t0;
    assert.ok(ms < 500, `${k}: ${ms.toFixed(0)} ms`);
  }
});

test("watchlist: any term matches, each term like a search; empty list matches nothing", () => {
  const all = searchCards();
  const terms = ["IOS XE", "zurich gateway", "  "];
  assert.equal(F.apply(all, { watch: true }, NOW, terms).map((c) => c.id).join(","), "cis,srv");
  assert.equal(F.apply(all, { watch: true, q: "cisco" }, NOW, terms).map((c) => c.id).join(","), "cis");
  assert.equal(F.apply(all, { watch: true }, NOW, []).length, 0);
  assert.equal(F.apply(all, { watch: true }, NOW, undefined).length, 0);
  assert.equal(F.apply(all, {}, NOW, []).length, all.length, "terms ignored when watch is off");
  const prepared = F.prepareTerms(["Windows Server", 7, "microsoft"]);
  assert.equal(F.watchHit(all[0], prepared), "Windows Server", "first matching term wins");
  assert.equal(F.watchHit(all[1], prepared), "microsoft");
  assert.equal(F.watchHit(all[2], prepared), "");
});


test("relevance: each part of the 0-100 formula", () => {
  const [c] = F.prepare([{ sev: "critical", score: 10, exploited: true, epss: 1, published: ago(0),
    sources: ["nvd", "cisa_kev", "nvd", "msrc"], title: "Cisco IOS XE flaw" }]);
  const r = F.relevance(c, NOW, F.prepareTerms(["ios xe"]));
  assert.deepEqual({ ...r.parts }, { severity: 35, exploited: 25, epss: 15, recent: 15, sources: 5, watchlist: 5 });
  assert.equal(r.score, 100);
  const [d] = F.prepare([{ sev: "high", score: null, exploited: false, epss: 0.01, published: ago(30), sources: ["nvd"] }]);
  const p = F.relevance(d, NOW, null).parts;
  assert.equal(p.severity, 24, "no score: points by severity word");
  assert.equal(p.epss, 1.5, "1 % exploit chance already counts (square root)");
  assert.equal(p.recent, 5.5, "about a third after 30 days");
  assert.equal(p.sources + p.exploited + p.watchlist, 0);
  const [k] = F.prepare([{ sev: "medium", score: 5, published: ago(400), exploited_since: ago(1) }]);
  assert.ok(F.relevance(k, NOW, null).parts.recent > 14, "added to CISA KEV yesterday counts as recent");
});

test("relevance: untrusted values never break it or push it out of 0-100", () => {
  for (const bad of [{}, { score: "9.8", epss: "1", sev: "<b>", exploited: "yes", sources: "nvd", published: "x" },
    { score: 1e9, epss: 1e9, published: ago(-1000), sources: Array(1000).fill(0).map((_, i) => `s${i}`) },
    { score: -5, epss: -1, published: ago(1e6) }]) {
    const [c] = F.prepare([bad]);
    const r = F.relevance(c, NOW, F.prepareTerms(["x"]));
    assert.ok(Number.isInteger(r.score) && r.score >= 0 && r.score <= 100, JSON.stringify(bad));
  }
  const [s] = F.prepare([{ score: "9.8", exploited: "yes" }]);
  assert.equal(F.relevance(s, NOW, null).parts.exploited, 0, "only a real true counts");
});

test("relevance sort: exploited and fresh first, watchlist breaks the tie", () => {
  const all = F.prepare([
    { id: "old", sev: "critical", score: 9.8, exploited: false, published: ago(300), title: "a" },
    { id: "kev", sev: "high", score: 7.5, exploited: true, epss: 0.4, published: ago(2), title: "b" },
    { id: "w1", sev: "medium", score: 5, published: ago(10), title: "nginx bug" },
    { id: "w2", sev: "medium", score: 5, published: ago(10), title: "apache bug" },
  ]);
  assert.equal(ids(F.sort(all, "relevance", { now: NOW, terms: [] })), "kevoldw1w2");
  assert.equal(ids(F.sort(all, "relevance", { now: NOW, terms: ["apache"] })), "kevoldw2w1");
  assert.ok(F.SORTS.includes("relevance"));
});

test("change notes in plain words, bookkeeping left out", () => {
  const names = { msrc: "Microsoft MSRC" };
  assert.equal(F.plainNote("source added: nvd; cwes changed; nvd_cvss_vector added", names), "");
  assert.equal(F.plainNote("cpe_vendors added; cpe_products added"), "");
  assert.equal(F.plainNote("source added: nvd; severity unrated → 9.8 (nvd); cwes added"), "Severity rated 9.8 (NVD)");
  assert.equal(F.plainNote("severity 7.5 → 9.8 (vendor); title changed; summary changed"),
    "Severity 7.5 → 9.8 (vendor) · Description updated");
  assert.equal(F.plainNote("now an exploited vulnerability; exploited: no → yes"), "Now known to be exploited");
  assert.equal(F.plainNote("source added: msrc", names), "Also listed by Microsoft MSRC");
  assert.equal(F.plainNote("source added: toString", names), "Also listed by toString");
  assert.equal(F.plainNote("EPSS 5 % → 40 %"), "Exploit chance 5 % → 40 %");
  assert.equal(F.plainNote("products added: Windows 11 version 24H2"), "More products: Windows 11 version 24H2");
  assert.equal(F.plainNote("kev_due_date added"), "CISA KEV details updated");
  assert.equal(F.plainNote("something new from a source"), "something new from a source");
  assert.equal(F.plainNote(null), "");
  assert.equal(F.plainNote(42), "");
});

test("latest change: only a change a reader can see lifts an item", () => {
  const all = F.prepare([
    { id: "old-nvd", published: ago(300), changed: ago(0.01), note: "source added: nvd; cwes changed" },
    { id: "new", published: ago(0.5), changed: ago(0.5), note: null },
    { id: "old-sev", published: ago(200), changed: ago(0.1), note: "severity unrated → 9.8 (vendor)" },
    { id: "older", published: ago(2), changed: ago(2), note: null },
  ]);
  assert.equal(ids(F.sort(all, "changed")), "old-sevnewolderold-nvd");
});

test("search finds category and platform tags too", () => {
  const all = F.prepare([
    { id: "x", title: "Foo admin page flaw", categories: ["SQL injection"], platforms: ["Web applications"], sources: [] },
    { id: "y", title: "Bar crash", categories: ["Denial of service"], sources: [] },
  ]);
  assert.equal(ids(F.apply(all, { q: "sql injection" }, NOW)), "x");
  assert.equal(ids(F.apply(all, { q: "web applications" }, NOW)), "x");
});

test("briefing: newly exploited, then news and breaches, then today's criticals, then the rest", () => {
  const all = F.prepare([
    { id: "old", type: "vulnerability", sev: "high", published: ago(40), changed: ago(40) },
    { id: "crit-low", type: "vulnerability", sev: "critical", score: 9.1, published: ago(0.2) },
    { id: "kev", type: "exploited_vulnerability", sev: "high", exploited: true, published: ago(300),
      exploited_since: ago(2).slice(0, 10) },
    { id: "news", type: "news", sev: "unrated", published: ago(5) },
    { id: "crit-top", type: "vulnerability", sev: "critical", score: 10, published: ago(0.5) },
    { id: "crit-old", type: "vulnerability", sev: "critical", score: 10, published: ago(3) },
    { id: "kev-old", type: "exploited_vulnerability", sev: "critical", exploited: true, published: ago(400),
      exploited_since: ago(90).slice(0, 10) },
    { id: "breach", type: "breach", sev: "unrated", published: ago(1) },
    { id: "patch", type: "patch", sev: "critical", score: 9.8, published: ago(0.1) },
  ]);
  const order = F.sort(all, "briefing", { now: NOW }).map((c) => c.id);
  assert.deepEqual(order.slice(0, 5), ["kev", "breach", "news", "crit-top", "crit-low"]);
  assert.deepEqual(order.slice(5).sort(), ["crit-old", "kev-old", "old", "patch"]);
  assert.deepEqual(all.map((c) => F.briefingGroup(c, NOW)), [0, 1, 3, 2, 1, 0, 0, 2, 0]);
  assert.equal(F.BRIEFING_GROUPS.length, 4);
  assert.equal(F.SORTS[0], "briefing");
});

test("same-day repeats are folded under the first card; exploited, news and breaches never", () => {
  const day = "2026-11-10T17:00:00Z";
  const c = (id, extra) => ({ id, type: "vulnerability", title: "Microsoft Office Word Remote Code Execution Vulnerability",
    published: day, ...extra });
  const sorted = F.prepare([
    c("w1"), c("other", { title: "Something else" }), c("w2", { title: "microsoft office word remote code execution vulnerability" }),
    c("w3", { published: "2026-12-08T17:00:00Z" }), c("w4", { exploited: true }), c("w5"),
    { id: "n1", type: "news", title: "Same news", published: day }, { id: "n2", type: "news", title: "Same news", published: day },
  ]);
  const g = F.group(sorted);
  assert.equal(JSON.stringify(g.cards.map((x) => x.id)), '["w1","other","w3","w4","n1","n2"]');
  assert.equal(JSON.stringify([...g.more].map(([k, v]) => [k, v.map((x) => x.id)])), '[["w1",["w2","w5"]]]');
  assert.equal(F.group([]).cards.length, 0);
  assert.equal(F.group([{ id: "x" }, { id: "y" }]).cards.length, 2, "no title or date: never folded");
});
