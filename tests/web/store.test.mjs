// node --test tests/web/*.test.mjs   (no packages needed)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const ctx = {};
for (const f of ["filters.js", "store.js"]) {
  vm.runInNewContext(readFileSync(new URL(`../../threatlens/web/${f}`, import.meta.url), "utf8"), ctx);
}
const S = ctx.TLStore;
const clean = ctx.TLFilters.clean;
const plain = (x) => JSON.parse(JSON.stringify(x));

function memory() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), m };
}
const blocked = { getItem() { throw new Error("SecurityError"); }, setItem() { throw new Error("SecurityError"); } };

test("round trip through storage", () => {
  const st = memory();
  const state = { terms: ["FortiOS", "Windows Server"], views: [{ name: "My Windows", filter: { platform: "Windows", sev: ["critical"] }, sort: "severity" }] };
  assert.equal(S.save(st, state), true);
  const back = S.load(st, clean);
  assert.equal(back.stored, true);
  assert.deepEqual(plain(back.state.terms), ["FortiOS", "Windows Server"]);
  assert.equal(back.state.views[0].sort, "severity");
  assert.equal(back.state.views[0].filter.platform, "Windows");
});

test("blocked storage: the page still gets a usable empty state and save says false", () => {
  const r = S.load(blocked, clean);
  assert.equal(r.stored, false);
  assert.deepEqual(plain(r.state), { terms: [], views: [] });
  assert.equal(S.save(blocked, r.state), false);
});

test("hostile or broken stored data is cleaned", () => {
  for (const raw of ["not json", "[]", "null", '{"terms": "x", "views": {}}']) {
    const st = memory(); st.setItem(S.KEY, raw);
    assert.deepEqual(plain(S.load(st, clean).state), { terms: [], views: [] }, raw);
  }
  const st = memory();
  st.setItem(S.KEY, JSON.stringify({
    terms: ["  a   b ", "A B", 5, "", "x".repeat(200), ...Array.from({ length: 80 }, (_, i) => `t${i}`)],
    views: [{ name: "v", filter: { evil: 1, sev: ["<img>"], days: 3 }, sort: "drop table" }, { name: "V" }, { name: "" }, 7, null],
  }));
  const s = S.load(st, clean).state;
  assert.equal(s.terms[0], "a b", "spaces collapsed");
  assert.equal(s.terms.length, S.MAX_TERMS, "capped");
  assert.ok(!s.terms.includes("A B"), "duplicates in any case dropped");
  assert.equal(s.terms[1].length, S.MAX_TERM);
  assert.equal(s.views.length, 1, "duplicate, empty and non-object views dropped");
  assert.equal(s.views[0].sort, "changed");
  assert.deepEqual(plain(s.views[0].filter.sev), []);
  assert.equal(s.views[0].filter.days, 0);
  assert.ok(!("evil" in s.views[0].filter));
});

test("putView replaces a view of the same name and caps the list", () => {
  let views = [{ name: "A", filter: clean({}), sort: "changed" }];
  views = S.putView(views, { name: "a", filter: clean({ exploited: true }), sort: "epss" });
  assert.equal(views.length, 1);
  assert.equal(views[0].sort, "epss");
  for (let i = 0; i < 30; i++) views = S.putView(views, { name: `v${i}`, filter: clean({}), sort: "changed" });
  assert.equal(views.length, S.MAX_VIEWS);
});
