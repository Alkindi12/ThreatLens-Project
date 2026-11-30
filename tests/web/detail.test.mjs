// node --test tests/web/*.test.mjs   (no packages needed)
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const ctx = {};
vm.runInNewContext(readFileSync(new URL("../../threatlens/web/detail.js", import.meta.url), "utf8"), ctx);
const D = ctx.TLDetail;
const plain = (x) => JSON.parse(JSON.stringify(x));

test("another vendor's CVE: Microsoft and Red Hat fixes are for their own products (CVE-2026-97229)", () => {
  const gitlab = { all_vendors: ["GitLab"], extra: { cve_assigner: "GitLab", msrc_release: "2026-Oct",
    msrc_severity: "Critical", redhat_fix_available: true } };
  assert.deepEqual(plain(D.vendorFacts(gitlab)), {
    ratings: [["Microsoft rating", "Critical (for Microsoft products that include it)"]],
    fixes: [["Also fixed by", "Microsoft 2026-Oct update, for Microsoft products that include it"],
            ["Also fixed by", "Fix available · Red Hat, for Red Hat products that include it"]],
  });
});

test("the company's own CVE keeps the short wording", () => {
  const windows = { all_vendors: ["Microsoft"], extra: { msrc_release: "2026-Nov", msrc_severity: "Important" } };
  assert.deepEqual(plain(D.vendorFacts(windows)), {
    ratings: [["Microsoft rating", "Important"]], fixes: [["Patch", "Microsoft 2026-Nov update"]] });
  const rhel = { vendors: ["redhat"], extra: { redhat_severity: "important", redhat_fix_available: true } };
  assert.deepEqual(plain(D.vendorFacts(rhel)), {
    ratings: [["Red Hat rating", "important"]], fixes: [["Patch", "Fix available · Red Hat"]] });
  assert.equal(D.owns({ extra: { cve_assigner: "Microsoft Corporation" } }, { match: /microsoft/i }), true, "assigner counts");
});

test("missing or hostile values give nothing, never a crash", () => {
  assert.deepEqual(plain(D.vendorFacts({})), { ratings: [], fixes: [] });
  assert.deepEqual(plain(D.vendorFacts(null)), { ratings: [], fixes: [] });
  const odd = { all_vendors: "Microsoft", extra: { msrc_release: 7, msrc_severity: ["x"], redhat_fix_available: "yes" } };
  assert.deepEqual(plain(D.vendorFacts(odd)), { ratings: [], fixes: [] });
});

test("GitHub advisories: rating, fixed versions and packages with no fix", () => {
  const item = { extra: { ghsa_severity: "moderate", ghsa_packages: [
    { ecosystem: "Packagist", name: "contao/core-bundle", fixed: ["5.3.50", "5.7.12"] },
    { ecosystem: "npm", name: "left-open", fixed: [] }] } };
  assert.deepEqual(plain(D.packageFacts(item)), [["GitHub rating", "moderate"],
    ["Fixed in", "Packagist contao/core-bundle 5.3.50, 5.7.12"], ["No fixed version yet", "npm left-open"]]);
});

test("GitHub package facts ignore hostile or missing values", () => {
  assert.deepEqual(plain(D.packageFacts({})), []);
  assert.deepEqual(plain(D.packageFacts(null)), []);
  const odd = { extra: { ghsa_severity: 5, ghsa_packages: [null, { name: 7, ecosystem: "npm" }, { name: "x", ecosystem: "npm", fixed: "1.0" }, "s"] } };
  assert.deepEqual(plain(D.packageFacts(odd)), [["No fixed version yet", "npm x"]]);
  assert.deepEqual(plain(D.packageFacts({ extra: { ghsa_packages: "lots" } })), []);
});

test("Cisco rating on another vendor's CVE is worded for Cisco products (nginx in Cisco gear)", () => {
  const nginx = { all_vendors: ["F5"], extra: { cisco_severity: "high" } };
  assert.deepEqual(plain(D.vendorFacts(nginx)), {
    ratings: [["Cisco rating", "high (for Cisco products that include it)"]], fixes: [] });
  const asa = { vendors: ["Cisco"], extra: { cisco_severity: "critical" } };
  assert.deepEqual(plain(D.vendorFacts(asa)), { ratings: [["Cisco rating", "critical"]], fixes: [] });
});

test("Ubuntu fix on another vendor's CVE (pcre in Ubuntu)", () => {
  const pcre = { all_vendors: ["PCRE"], extra: { ubuntu_fix_available: true } };
  assert.deepEqual(plain(D.vendorFacts(pcre)), { ratings: [],
    fixes: [["Also fixed by", "Fix available · Ubuntu, for Ubuntu products that include it"]] });
  const own = { all_vendors: ["Canonical"], extra: { ubuntu_fix_available: true } };
  assert.deepEqual(plain(D.vendorFacts(own)), { ratings: [], fixes: [["Patch", "Fix available · Ubuntu"]] });
});

test("HIBP breach facts", () => {
  const b = { extra: { breach_date: "2026-09-06", pwn_count: 355051, data_classes: ["Email addresses"], domain: "bromcom.com" } };
  assert.deepEqual(plain(D.breachFacts(b)), [["Breach date", "2026-09-06"], ["Accounts", "355,051"],
    ["Data exposed", "Email addresses"], ["Domain", "bromcom.com"]]);
  const odd = { extra: { breach_date: "<b>soon</b>", pwn_count: "lots", data_classes: "x", stealer_log: true } };
  assert.deepEqual(plain(D.breachFacts(odd)), [["Kind", "Stealer-log collection (malware-stolen logins)"]]);
  assert.deepEqual(plain(D.breachFacts(null)), []);
});

test("ATT&CK techniques: MITRE links built from the id, bad entries dropped", () => {
  const item = { extra: { attack_techniques: [
    { id: "T1190", name: "Exploit Public-Facing Application", tactics: ["Initial Access"] },
    { id: "T1059.001", name: "PowerShell", tactics: ["Execution"] },
    { id: "javascript:alert(1)", name: "x" }, { id: "T1", name: "short" }, { id: "T1105", name: 7 }, null] } };
  assert.deepEqual(plain(D.attackTechniques(item)), [
    { id: "T1190", name: "Exploit Public-Facing Application", tactics: ["Initial Access"], url: "https://attack.mitre.org/techniques/T1190/" },
    { id: "T1059.001", name: "PowerShell", tactics: ["Execution"], url: "https://attack.mitre.org/techniques/T1059/001/" }]);
  assert.deepEqual(plain(D.attackTechniques({ extra: { attack_techniques: "T1190" } })), []);
  assert.deepEqual(plain(D.attackTechniques(null)), []);
});

test("AI explanation: four parts in order, model and date only when well formed", () => {
  const e = { what_happened: "A flaw.", how_it_works: "Bad input.", who_is_affected: "Router 2.1 owners.",
    what_to_do: "Update.", label: "AI-generated summary", model: "gemini-3.5-flash-lite", created: "2026-11-26T10:00:00Z" };
  assert.deepEqual(plain(D.explanation({ explanation: e })), {
    parts: [["What happened", "A flaw."], ["How it works", "Bad input."], ["Who is affected", "Router 2.1 owners."],
            ["What to do", "Update."]],
    model: "gemini-3.5-flash-lite", created: "2026-11-26" });
  assert.equal(D.explanation({ explanation: { ...e, model: "<img src=x>", created: "soon" } }).model, null);
});

test("AI explanation: missing or malformed -> no section at all", () => {
  const e = { what_happened: "A", how_it_works: "B", who_is_affected: "C", what_to_do: "D" };
  assert.equal(D.explanation({}), null);
  assert.equal(D.explanation(null), null);
  assert.equal(D.explanation({ explanation: "text" }), null);
  assert.equal(D.explanation({ explanation: { ...e, what_to_do: 5 } }), null);
  assert.equal(D.explanation({ explanation: { ...e, how_it_works: "  " } }), null);
  assert.equal(D.explanation({ explanation: { ...e, who_is_affected: "x".repeat(1001) } }), null);
});
