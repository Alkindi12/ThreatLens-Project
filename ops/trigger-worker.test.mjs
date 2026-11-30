// Tests for ops/trigger-worker.js with a fake GitHub API and a fake KV store.
// Run: node ops/trigger-worker.test.mjs   (Node 18+; no packages)
import worker from "./trigger-worker.js";

let passed = 0, failed = 0;
function check(cond, name) { if (cond) passed++; else { failed++; console.log("FAIL", name); } }

class FakeKV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, String(v)); }
  async delete(k) { this.m.delete(k); }
}

const PASSWORD = "correct horse battery staple 2026!";  // pragma: allowlist secret (test value)
let calls = [];
let githubStatus = 204;
globalThis.fetch = async (url, opt) => {
  calls.push({ url: String(url), method: opt.method, body: opt.body, auth: opt.headers.Authorization });
  if (String(url).includes("/runs?")) {
    return new Response(JSON.stringify({ workflow_runs: [
      { created_at: "2026-11-22T09:07:25Z", event: "workflow_dispatch", status: "completed", conclusion: "success",
        html_url: "https://github.com/someone/threatlens/actions/runs/1" }] }), { status: 200 });
  }
  return new Response(null, { status: githubStatus });
};

const env = () => ({ GITHUB_REPO: "someone/threatlens", GITHUB_TOKEN: "gh-test-token", ADMIN_PASSWORD: PASSWORD, STATE: new FakeKV() });
const req = (path, body, { token, ip = "1.2.3.4", method = "POST", type = "application/json" } = {}) =>
  new Request(`https://w.example${path}`, {
    method, body: method === "POST" ? JSON.stringify(body || {}) : undefined,
    headers: { "Content-Type": type, "CF-Connecting-IP": ip, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
const call = async (e, path, body, opts) => {
  const r = await worker.fetch(req(path, body, opts), e);
  return { status: r.status, data: await r.json().catch(() => null), headers: r.headers };
};
const login = async (e) => (await call(e, "/admin/api/login", { password: PASSWORD })).data.token;

// --- hourly trigger --------------------------------------------------------------
{
  const e = env(); calls = [];
  await worker.scheduled({ cron: "7 * * * *" }, e);
  check(calls.length === 1 && calls[0].url.endsWith("/workflows/update.yml/dispatches"), "cron starts update");
  check(JSON.parse(calls[0].body).ref === "main" && calls[0].auth === "Bearer gh-test-token", "ref main, token");
  await worker.scheduled({ cron: "23 2 * * *" }, e);
  check(JSON.parse(calls[1].body).inputs.kind === "auto", "nightly backup kind auto");
  await worker.scheduled({ cron: "0 13 * * FRI" }, e);
  check(calls[2].url.endsWith("/workflows/digest.yml/dispatches") && JSON.parse(calls[2].body).inputs.mode === "send",
        "Friday weekly summary, mode send");
  githubStatus = 401;
  try { await worker.scheduled({ cron: "7 * * * *" }, e); check(false, "401 throws"); }
  catch (err) { check(/401/.test(err.message) && !/gh-test-token/.test(err.message), "401 throws without token"); }
  githubStatus = 204;
  try { await worker.scheduled({ cron: "1 1 * * *" }, e); check(false, "unknown cron throws"); } catch { passed++; }
  // trigger still works without the admin bindings
  calls = [];
  await worker.scheduled({ cron: "7 * * * *" }, { GITHUB_REPO: "someone/threatlens", GITHUB_TOKEN: "x" });
  check(calls.length === 1, "cron works without STATE/ADMIN_PASSWORD");
  check(calls[0].url.startsWith("https://api.github.com/repos/someone/threatlens/"), "repository from GITHUB_REPO");
  // self-hosting: no repository built in; a missing or odd GITHUB_REPO fails loudly and calls nothing
  for (const bad of [undefined, "", "a b/c", "x/..", "x/y/z", "evil.com#/x"]) {
    calls = [];
    try { await worker.scheduled({ cron: "7 * * * *" }, { GITHUB_REPO: bad, GITHUB_TOKEN: "x" }); check(false, `bad repo ${bad} throws`); }
    catch (err) { check(/GITHUB_REPO/.test(err.message) && calls.length === 0, `bad repo ${bad} refused`); }
  }
}

// --- public address and admin switch ------------------------------------------------
{
  calls = [];
  let r = await worker.fetch(new Request("https://w.example/"), env());
  check(r.status === 404 && calls.length === 0, "root is 404 and starts nothing");
  r = await worker.fetch(new Request("https://w.example/admin"), { GITHUB_REPO: "someone/threatlens", GITHUB_TOKEN: "x" });
  check(r.status === 404, "admin off without ADMIN_PASSWORD and STATE");
  r = await worker.fetch(new Request("https://w.example/admin"), { ...env(), ADMIN_PASSWORD: "short" });  // pragma: allowlist secret (test value)
  check(r.status === 404, "admin off with a short password");
  r = await worker.fetch(new Request("https://w.example/admin"), env());
  const html = await r.text();
  check(r.status === 200 && /ThreatLens admin/.test(html), "admin page served");
  check(/script-src 'self'/.test(r.headers.get("Content-Security-Policy")) && !/<script>/.test(html), "CSP, no inline script");
  check(r.headers.get("Cache-Control") === "no-store", "admin page not cached");
  check(/<script src="\/admin-theme.js"><\/script>/.test(html) && /<option value="comic">Comic<\/option>/.test(html), "theme chooser, applied before drawing");
  r = await worker.fetch(new Request("https://w.example/admin-theme.js"), env());
  const themeJs = await r.text();
  check(r.status === 200 && /OK\.includes\(v\)/.test(themeJs) && /try \{/.test(themeJs), "theme script: known values only, storage guarded");
}

// --- login, sessions, lockout --------------------------------------------------------
{
  const e = env();
  let r = await call(e, "/admin/api/status", {});
  check(r.status === 401, "status needs a session");
  r = await call(e, "/admin/api/login", { password: "wrong" });  // pragma: allowlist secret (test value)
  check(r.status === 401 && r.data.error === "Wrong password.", "wrong password refused");
  const token = await login(e);
  check(/^\d+\.[0-9a-f]{64}$/.test(token), "session token issued");
  r = await call(e, "/admin/api/status", {}, { token });
  check(r.status === 200 && r.data.paused === null && r.data.updates.length === 1, "status with session");
  r = await call(e, "/admin/api/status", {}, { token: token.replace(/.$/, (c) => (c === "0" ? "1" : "0")) });
  check(r.status === 401, "tampered session refused");
  const expired = `${Date.now() - 1000}.${token.split(".")[1]}`;
  r = await call(e, "/admin/api/status", {}, { token: expired });
  check(r.status === 401, "expired session refused");
  const other = { ...e, ADMIN_PASSWORD: PASSWORD + "x" };
  r = await call(other, "/admin/api/status", {}, { token });
  check(r.status === 401, "changing the password ends sessions");
  r = await call(e, "/admin/api/status", {}, { token, type: "text/plain" });
  check(r.status === 415, "non-JSON refused");
  r = await worker.fetch(new Request("https://w.example/admin/api/status", { headers: { Authorization: `Bearer ${token}` } }), e);
  check(r.status === 405, "GET on the API refused");
}
{
  const e = env();
  for (let i = 0; i < 5; i++) await call(e, "/admin/api/login", { password: `bad${i}` }, { ip: "9.9.9.9" });  // pragma: allowlist secret (test value)
  let r = await call(e, "/admin/api/login", { password: PASSWORD }, { ip: "9.9.9.9" });
  check(r.status === 429, "5 wrong tries lock the address, even with the right password");
  r = await call(e, "/admin/api/login", { password: PASSWORD }, { ip: "8.8.8.8" });
  check(r.status === 200, "another address still logs in");
  for (let i = 0; i < 30; i++) await call(e, "/admin/api/login", { password: "x" }, { ip: `10.0.0.${i}` });
  r = await call(e, "/admin/api/login", { password: PASSWORD }, { ip: "8.8.4.4" });
  check(r.status === 429, "30 wrong tries in total lock everyone");
}

// --- pause, resume, run now ------------------------------------------------------------
{
  const e = env(); const token = await login(e);
  calls = [];
  let r = await call(e, "/admin/api/pause", { confirm: "yes" }, { token });
  check(r.status === 400 && calls.length === 0, "pause needs the word PAUSE");
  r = await call(e, "/admin/api/pause", { confirm: "PAUSE", reason: "testing\nthe switch" }, { token });
  check(r.status === 200 && r.data.paused && r.data.errors.length === 0, "pause ok");
  check(calls.filter((c) => c.method === "PUT" && /\/(update|backup|digest)\.yml\/disable$/.test(c.url)).length === 3, "all three workflows disabled");
  const p = JSON.parse(await e.STATE.get("paused"));
  check(p.reason === "testing the switch", "reason kept, control characters removed");
  calls = [];
  await worker.scheduled({ cron: "7 * * * *" }, e);
  await worker.scheduled({ cron: "23 2 * * *" }, e);
  await worker.scheduled({ cron: "0 13 * * FRI" }, e);
  check(calls.length === 0, "paused: cron starts nothing");
  r = await call(e, "/admin/api/update", {}, { token });
  check(r.status === 409, "paused: update now refused");
  r = await call(e, "/admin/api/backup", { kind: "full" }, { token });
  check(r.status === 409, "paused: backup now refused");
  r = await call(e, "/admin/api/status", {}, { token });
  check(r.data.paused && r.data.log[0].action === "pause" && r.data.log[0].ok, "status shows paused and the log");
  calls = [];
  r = await call(e, "/admin/api/resume", { confirm: "RESUME" }, { token });
  check(r.status === 200 && !r.data.paused, "resume ok");
  check(calls.filter((c) => /\/enable$/.test(c.url)).length === 3, "all three workflows enabled");
  check(calls.some((c) => c.url.endsWith("/update.yml/dispatches")), "catch-up update started");
  check((await e.STATE.get("paused")) === null, "pause flag cleared");
  calls = [];
  r = await call(e, "/admin/api/backup", { kind: "state" }, { token });
  check(r.status === 200 && JSON.parse(calls[0].body).inputs.kind === "state", "quick backup");
  r = await call(e, "/admin/api/backup", { kind: "drop table" }, { token });
  check(r.status === 400, "unknown backup kind refused");
  r = await call(e, "/admin/api/update", {}, { token });
  check(r.status === 200, "update now");
  // GitHub refuses to enable: stays paused, error reported
  await call(e, "/admin/api/pause", { confirm: "PAUSE" }, { token });
  githubStatus = 403;
  r = await call(e, "/admin/api/resume", { confirm: "RESUME" }, { token });
  check(r.data.paused && r.data.errors.length === 3 && (await e.STATE.get("paused")) !== null, "failed resume stays paused");
  githubStatus = 204;
  const log = JSON.parse(await e.STATE.get("log"));
  check(log[0].action === "resume" && log[0].ok === false, "failed resume logged");
  check(!JSON.stringify(log).includes(PASSWORD) && !JSON.stringify(log).includes("gh-test-token"), "no secrets in the log");
}

// --- served page scripts parse (a "\n" inside the template string once broke a script) ---
{
  const e = env();
  for (const path of ["/admin.js", "/admin-theme.js"]) {
    const code = await (await worker.fetch(new Request(`https://w.example${path}`), e)).text();
    try { new Function(code); passed++; } catch (err) { failed++; console.log("FAIL", path, "does not parse:", err.message); }
  }
  const html = await (await worker.fetch(new Request("https://w.example/admin"), e)).text();
  check(html.includes('id="fix-save"') && html.includes('id="fix-download"'), "admin page has the corrections card");
}

// --- tag corrections ------------------------------------------------------------------
{
  const e = env();
  const token = await login(e);
  let r = await call(e, "/admin/api/corrections", {}, { token });
  check(r.status === 200 && r.data.categories.includes("Injection") && r.data.format === "threatlens-tag-corrections/1"
    && Object.keys(r.data.corrections).length === 0, "corrections: empty list and the categories");
  r = await call(e, "/admin/api/correct", { id: "cve-2026-1234", add: ["Injection", "Not a tag"], remove: ["Phishing"], reason: "SQL in text" }, { token });
  check(r.status === 200 && JSON.stringify(r.data.corrections["cve:CVE-2026-1234"].add) === '["Injection"]'
    && JSON.stringify(r.data.corrections["cve:CVE-2026-1234"].remove) === '["Phishing"]', "bare CVE number accepted, unknown tag dropped");
  check(r.data.corrections["cve:CVE-2026-1234"].reason === "SQL in text", "reason kept");
  for (const [body, name] of [
    [{ id: "cve:CVE-2026-1", add: [], remove: [] }, "nothing chosen"],
    [{ id: "cve:CVE-2026-1", add: ["Injection"], remove: ["Injection"] }, "add and remove the same"],
    [{ id: "<script>", add: ["Injection"] }, "bad id"],
    [{ id: "__proto__", add: ["Injection"] }, "prototype id"],
  ]) {
    r = await call(e, "/admin/api/correct", body, { token });
    check(r.status === 400, "refused: " + name);
  }
  r = await call(e, "/admin/api/correct", { id: "cve:CVE-2026-9", add: ["Injection"] });
  check(r.status === 401, "corrections need a login");
  const log = JSON.parse(await e.STATE.get("log"));
  check(log[0].action === "correct-tags" && log[0].detail.includes("cve:CVE-2026-1234"), "correction logged");
  r = await call(e, "/admin/api/uncorrect", { id: "cve:CVE-2026-1234" }, { token });
  check(r.status === 200 && Object.keys(r.data.corrections).length === 0, "correction deleted");
  r = await call(e, "/admin/api/uncorrect", { id: "cve:CVE-2026-1234" }, { token });
  check(r.status === 404, "deleting a missing correction says so");
}

console.log(`${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
