// ThreatLens watchlist and saved views (Stage 2, step 6), kept only in this browser.
// Nothing leaves the browser. When storage is blocked (private mode, strict settings) the
// page keeps working: changes live until the page is closed, and save() reports false.
// Whatever is read back is untrusted (another script or an old version may have written it),
// so it is cleaned to known shapes and sizes before use.
"use strict";

(function (root) {
  const KEY = "threatlens-watch";
  const MAX_TERMS = 50;
  const MAX_TERM = 60;
  const MAX_VIEWS = 20;
  const MAX_NAME = 40;
  const SORTS = ["briefing", "changed", "published", "severity", "exploited", "epss", "relevance"];

  function text(v, max) {
    return typeof v === "string" ? v.replace(/\s+/g, " ").trim().slice(0, max) : "";
  }

  // A term to watch: words in a product, vendor, CVE or title. Duplicates (any case) dropped.
  function cleanTerms(raw) {
    const out = [];
    const seen = new Set();
    for (const t of Array.isArray(raw) ? raw : []) {
      const term = text(t, MAX_TERM);
      if (!term || seen.has(term.toLowerCase())) continue;
      seen.add(term.toLowerCase());
      out.push(term);
      if (out.length >= MAX_TERMS) break;
    }
    return out;
  }

  // A saved view: a name, a filter (cleaned again by TLFilters when used) and a sort order.
  function cleanViews(raw, cleanFilter) {
    const out = [];
    const seen = new Set();
    for (const v of Array.isArray(raw) ? raw : []) {
      if (!v || typeof v !== "object") continue;
      const name = text(v.name, MAX_NAME);
      if (!name || seen.has(name.toLowerCase())) continue;
      seen.add(name.toLowerCase());
      out.push({ name, filter: cleanFilter(v.filter), sort: SORTS.includes(v.sort) ? v.sort : "changed" });
      if (out.length >= MAX_VIEWS) break;
    }
    return out;
  }

  function clean(raw, cleanFilter) {
    const r = raw && typeof raw === "object" ? raw : {};
    return { terms: cleanTerms(r.terms), views: cleanViews(r.views, cleanFilter) };
  }

  // storage: window.localStorage, or a stand-in in tests. Access itself may throw.
  function load(storage, cleanFilter) {
    try {
      return { state: clean(JSON.parse(storage.getItem(KEY) || "{}"), cleanFilter), stored: true };
    } catch {
      return { state: clean({}, cleanFilter), stored: false };
    }
  }

  function save(storage, state) {
    try {
      storage.setItem(KEY, JSON.stringify({ terms: state.terms, views: state.views }));
      return true;
    } catch {
      return false;
    }
  }

  // Add a view; a view with the same name (any case) is replaced in place.
  function putView(views, view) {
    const i = views.findIndex((v) => v.name.toLowerCase() === view.name.toLowerCase());
    const next = views.slice();
    if (i >= 0) next[i] = view; else next.push(view);
    return next.slice(0, MAX_VIEWS);
  }

  root.TLStore = { KEY, MAX_TERMS, MAX_TERM, MAX_VIEWS, MAX_NAME, cleanTerms, cleanViews, clean, load, save, putView };
})(typeof window !== "undefined" ? window : globalThis);
