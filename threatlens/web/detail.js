// ThreatLens detail view: wording of vendor ratings and fixes (pure logic, tested in
// tests/web/detail.test.mjs). Every value comes from the feed files and is untrusted: it is
// only compared and returned as plain text, never inserted as HTML.
//
// Microsoft, Red Hat and Cisco also publish CVEs in other vendors' software that they ship in their
// own products (Ruby in Azure Linux and Satellite, Chromium in Edge, the Linux kernel). For a
// GitLab flaw, "Patch: Microsoft update" reads as if Microsoft fixed GitLab, so when the item's
// own vendors do not include that company, its rating and fix are worded as being for that
// company's products.
"use strict";

(function (root) {
  const COMPANIES = [
    { key: "msrc", name: "Microsoft", match: /microsoft/i },
    { key: "redhat", name: "Red Hat", match: /red\s*hat/i },
    { key: "cisco", name: "Cisco", match: /cisco/i },
    { key: "ubuntu", name: "Ubuntu", match: /ubuntu|canonical/i },
  ];

  function strings(v) {
    return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
  }

  // Is the company one of the item's own vendors (or the CVE's assigner)?
  function owns(item, company) {
    const extra = (item && item.extra) || {};
    const vendors = [...strings(item && item.all_vendors), ...strings(item && item.vendors)];
    if (typeof extra.cve_assigner === "string") vendors.push(extra.cve_assigner);
    return vendors.some((v) => company.match.test(v));
  }

  // [label, text] pairs for the detail facts, in display order.
  function vendorFacts(item) {
    const extra = (item && item.extra) || {};
    const ratings = [];
    const fixes = [];
    for (const c of COMPANIES) {
      const own = owns(item, c);
      const severity = extra[`${c.key}_severity`];
      if (typeof severity === "string" && severity) {
        ratings.push(own ? [`${c.name} rating`, severity] : [`${c.name} rating`, `${severity} (for ${c.name} products that include it)`]);
      }
      let fix = null;
      if (c.key === "msrc" && typeof extra.msrc_release === "string" && extra.msrc_release) {
        fix = `${c.name} ${extra.msrc_release} update`;
      } else if (extra[`${c.key}_fix_available`] === true) {
        fix = `Fix available · ${c.name}`;
      }
      if (fix) fixes.push(own ? ["Patch", fix] : ["Also fixed by", `${fix}, for ${c.name} products that include it`]);
    }
    return { ratings, fixes };
  }

  // GitHub advisories (OSV): GitHub's rating word and the open-source packages with their fixed versions.
  function packageFacts(item) {
    const extra = (item && item.extra) || {};
    const out = [];
    if (typeof extra.ghsa_severity === "string" && extra.ghsa_severity) out.push(["GitHub rating", extra.ghsa_severity]);
    const pkgs = Array.isArray(extra.ghsa_packages) ? extra.ghsa_packages : [];
    const fixed = [];
    const open = [];
    for (const p of pkgs.slice(0, 10)) {
      if (!p || typeof p.name !== "string" || typeof p.ecosystem !== "string") continue;
      const versions = strings(p.fixed).slice(0, 5);
      if (versions.length) fixed.push(`${p.ecosystem} ${p.name} ${versions.join(", ")}`);
      else open.push(`${p.ecosystem} ${p.name}`);
    }
    if (fixed.length) out.push(["Fixed in", fixed.join("; ")]);
    if (open.length) out.push(["No fixed version yet", open.join("; ")]);
    return out;
  }

  // Have I Been Pwned breaches: when it happened, how many accounts, what leaked.
  function breachFacts(item) {
    const extra = (item && item.extra) || {};
    const out = [];
    if (typeof extra.breach_date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(extra.breach_date)) out.push(["Breach date", extra.breach_date]);
    if (Number.isInteger(extra.pwn_count) && extra.pwn_count >= 0) out.push(["Accounts", extra.pwn_count.toLocaleString("en-US")]);
    const classes = strings(extra.data_classes).slice(0, 20);
    if (classes.length) out.push(["Data exposed", classes.join(", ")]);
    if (typeof extra.domain === "string" && extra.domain) out.push(["Domain", extra.domain]);
    if (extra.stealer_log === true) out.push(["Kind", "Stealer-log collection (malware-stolen logins)"]);
    if (extra.malware_operation === true) out.push(["Kind", "Breach of a malware operation"]);
    return out;
  }

  // ATT&CK techniques a source listed (CISA joint advisories): id, name, tactics, MITRE page.
  // The id must look like T1234 or T1234.001; the link is built here, never taken from the feed.
  function attackTechniques(item) {
    const extra = (item && item.extra) || {};
    const list = Array.isArray(extra.attack_techniques) ? extra.attack_techniques : [];
    const out = [];
    for (const t of list.slice(0, 60)) {
      if (!t || typeof t.id !== "string" || !/^T\d{4}(\.\d{3})?$/.test(t.id) || typeof t.name !== "string") continue;
      const [base, sub] = t.id.split(".");
      out.push({ id: t.id, name: t.name, tactics: strings(t.tactics),
        url: `https://attack.mitre.org/techniques/${base}/${sub ? `${sub}/` : ""}` });
    }
    return out;
  }

  // Stage 4: the AI explanation (four parts). Untrusted like everything else: only strings of a
  // sane length are kept, and they are shown as plain text. Anything malformed -> no section.
  const EXPLAIN_PARTS = [
    ["what_happened", "What happened"], ["how_it_works", "How it works"],
    ["who_is_affected", "Who is affected"], ["what_to_do", "What to do"],
  ];
  function explanation(item) {
    const e = item && item.explanation;
    if (!e || typeof e !== "object") return null;
    const parts = [];
    for (const [key, title] of EXPLAIN_PARTS) {
      const text = e[key];
      if (typeof text !== "string" || !text.trim() || text.length > 1000) return null;
      parts.push([title, text]);
    }
    const model = typeof e.model === "string" && /^[\w./:-]{1,80}$/.test(e.model) ? e.model : null;   // e.g. qwen/qwen3.8-27b (1.2)
    const created = typeof e.created === "string" && /^\d{4}-\d{2}-\d{2}/.test(e.created) ? e.created.slice(0, 10) : null;
    return { parts, model, created };
  }

  root.TLDetail = { vendorFacts, owns, packageFacts, breachFacts, attackTechniques, explanation };
})(typeof window !== "undefined" ? window : globalThis);
