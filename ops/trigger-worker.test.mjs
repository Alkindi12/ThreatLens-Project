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

// --- AI usage (1.2): newest artifact, unzipped, cleaned; token only to GitHub ----------
{
  const { deflateRawSync, crc32 } = await import("node:zlib");
  // A one-file zip like GitHub's (method 8 = deflate, or 0 = stored).
  const zip = (name, text, method = 8) => {
    const raw = Buffer.from(text), data = method === 8 ? deflateRawSync(raw) : raw, n = Buffer.from(name);
    const crc = crc32 ? crc32(raw) : 0;
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(raw.length, 22); local.writeUInt16LE(n.length, 26);
    const cd = Buffer.alloc(46); cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(method, 10); cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(data.length, 20); cd.writeUInt32LE(raw.length, 24); cd.writeUInt16LE(n.length, 28); cd.writeUInt32LE(0, 42);
    const cdAt = 30 + n.length + data.length;
    const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10);
    end.writeUInt32LE(46 + n.length, 12); end.writeUInt32LE(cdAt, 16);
    return Buffer.concat([local, n, data, cd, n, end]);
  };
  const DOC = { format: 1, generated: "2026-12-04T12:07:00Z", days: 7,
    today: [{ provider: "groq", model: "qwen/qwen3.8-27b", job: "explain", calls: 3, ok: 2, "429": 0, "404": 0, "503": 1,
              timeout: 0, error: 0, items: 3, rejected: 0, tokens: 2100, avg_seconds: 0.6, last_ok: "2026-12-04T12:07:30Z",
              remaining_requests: 997, remaining_tokens: 6100, prompt: "SECRET PROMPT", key: "gsk_x" }],
    week: [], budget: [{ name: "groq: tokens in 24 h", used: 150000, limit: 200000, share: 0.75, level: "warn" },
                       { name: "x", used: 1, limit: 2, share: 0.5, level: "<script>" }],
    checks: [{ level: "ok", name: "AI calls", text: "2 of 3 calls worked" }] };
  let mode = { zipBytes: zip("ai-usage.json", JSON.stringify(DOC)), artifacts: [{ id: 77, size_in_bytes: 900, expired: false, created_at: "2026-12-04T12:08:00Z" }], redirect: 302 };
  const seen = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, opt = {}) => {
    const u = String(url); const h = opt.headers || {};
    seen.push({ u, auth: h.Authorization || null, redirect: opt.redirect });
    if (u.includes("/actions/artifacts?name=ai-usage")) return new Response(JSON.stringify({ artifacts: mode.artifacts }), { status: 200 });
    if (u.endsWith("/actions/artifacts/77/zip")) return new Response(null, { status: mode.redirect, headers: mode.redirect === 302 ? { Location: "https://storage.example/blob?sig=1" } : {} });
    if (u.startsWith("https://storage.example/")) return new Response(mode.zipBytes, { status: 200 });
    return realFetch(url, opt);
  };
  const e = env();
  const t = await login(e);
  const status = async () => (await call(e, "/admin/api/status", {}, { token: t })).data.ai;

  let ai = await status();
  check(ai && ai.today && ai.today[0].model === "qwen/qwen3.8-27b" && ai.today[0]["503"] === 1, "AI usage read from the newest artifact");
  check(!("prompt" in ai.today[0]) && !("key" in ai.today[0]), "unknown fields are dropped");
  check(ai.budget[0].level === "warn" && ai.budget[1].level === "warn", "levels kept only when known");
  check(ai.checks[0].text === "2 of 3 calls worked" && ai.created === "2026-12-04T12:08:00Z", "checks and date passed on");
  const zipCall = seen.find((x) => x.u.endsWith("/zip")), blobCall = seen.find((x) => x.u.startsWith("https://storage.example/"));
  check(zipCall.auth === "Bearer gh-test-token" && zipCall.redirect === "manual", "token sent to GitHub, redirect not followed");
  check(blobCall && blobCall.auth === null, "token never sent to the storage address");

  mode.zipBytes = zip("ai-usage.json", JSON.stringify(DOC), 0);
  check((await status()).today[0].calls === 3, "stored (uncompressed) zip read too");
  mode.artifacts = [];
  check((await status()).none === true, "no artifact yet: says so");
  mode.artifacts = [{ id: 77, size_in_bytes: 900, expired: true }];
  check((await status()).none === true, "expired artifact: none");
  mode.artifacts = [{ id: 77, size_in_bytes: 10_000_000, expired: false }];
  check(/too large/.test((await status()).error), "oversized artifact refused");
  mode.artifacts = [{ id: 77, size_in_bytes: 900, expired: false }];
  mode.zipBytes = Buffer.from("not a zip at all, sorry");
  check(/not a zip/.test((await status()).error), "a broken file is an error, not a crash");
  mode.zipBytes = zip("ai-usage.json", JSON.stringify({ ...DOC, format: 2 }));
  check(/unknown AI usage format/.test((await status()).error), "unknown format refused");
  mode.redirect = 404;
  ai = await status();
  check(/404/.test(ai.error) && !/gh-test-token/.test(ai.error), "GitHub error reported without the token");
  const page = await worker.fetch(new Request("https://w.example/admin.js"), e).then((r) => r.text());
  check(page.includes("function renderAi") && !/innerHTML/.test(page), "page draws AI usage with textContent only");
  globalThis.fetch = realFetch;
}

console.log(`${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
