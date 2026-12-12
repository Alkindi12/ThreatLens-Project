// ThreatLens Cloudflare Worker: hourly trigger + admin page.
//
// 1. Cron triggers start the GitHub workflows through the API, because GitHub drops most
//    scheduled runs (2 of 14 hourly slots fired on 2026-11-21/22). Setup: docs/external-trigger.md.
// 2. /admin: a password-protected page to pause and resume everything, start a backup or an
//    update now, and see recent runs and an action log. Setup and rules: docs/admin.md.
//
// Bindings (Worker → Settings):
//   GITHUB_REPO     variable (plain text): this copy's repository, "owner/name"
//   GITHUB_TOKEN    secret: fine-grained token, this repository only, Actions read/write
//   ADMIN_PASSWORD  secret: long random password, kept in the owner's password manager
//   STATE           KV namespace: pause flag, action log, failed-login counters
// Cloudflare cron times are UTC, the same as GitHub's.
//
// Security: the GitHub token never leaves the Worker. The admin page holds only a session
// token (30 minutes, in memory, sent as a header, so no cookie and no cross-site requests).
// Wrong passwords lock the address for an hour after 5 tries, and everyone after 30 an hour.
// Without ADMIN_PASSWORD or STATE the admin page is off; the hourly trigger still works.

// The repository is a Worker variable, not built in, so a fork's Worker drives its own copy.
const REPO_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/(?!\.)[A-Za-z0-9._-]{1,100}$/;
const JOBS = {
  "7 * * * *": { workflow: "update.yml", inputs: {} },               // hourly collect
  // :42 catches the hourly CVE Program release (published about :21-:33, once :40), which the
  // :07 run only saw 35 minutes later; it also halves the wait for news (G1 check 2026-11-23).
  "42 * * * *": { workflow: "update.yml", inputs: {} },
  "23 2 * * *": { workflow: "backup.yml", inputs: { kind: "auto" } }, // nightly, full on Sunday
  "0 13 * * FRI": { workflow: "digest.yml", inputs: { mode: "send" } }, // weekly summary, Friday 13:00 UTC.
  // Cloudflare counts weekdays from Sunday = 1, so "5" would be Thursday: use the name.
};
const PAUSABLE = ["update.yml", "backup.yml", "digest.yml"];
const SESSION_MS = 30 * 60 * 1000;
const LOCK_S = 3600;
const MAX_FAILS_IP = 5;
const MAX_FAILS_ALL = 30;
const LOG_KEEP = 50;
// Tag corrections (Stage 3 step 3.5): the categories of threatlens/tagging/data/categories.json, same order
// (tests/test_corrections.py checks it). Saved in KV, downloaded, reviewed in a pull request.
const CATEGORIES = ["Remote code execution", "Privilege escalation", "Information disclosure", "Access control bypass", "Injection", "Cross-site scripting", "Memory corruption", "Path traversal", "Denial of service", "Ransomware", "Phishing", "Data breach", "Zero-day", "Supply chain", "Patch release"];
const CORRECTIONS_FORMAT = "threatlens-tag-corrections/1";
const MAX_CORRECTIONS = 5000;
const ITEM_ID = /^[a-z][a-z0-9_]{0,30}:[A-Za-z0-9._:\/-]{1,160}$/;

// ---------------------------------------------------------------------------
// GitHub API
// ---------------------------------------------------------------------------

function repoOf(env) {
  const repo = typeof env.GITHUB_REPO === "string" ? env.GITHUB_REPO.trim() : "";
  if (!REPO_RE.test(repo)) throw new Error('GITHUB_REPO is not set to "owner/name" (Worker → Settings → Variables)');
  return repo;
}

async function github(env, method, path, body) {
  const res = await fetch(`https://api.github.com/repos/${repoOf(env)}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "threatlens-trigger",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status < 200 || res.status > 299) {
    throw new Error(`${method} ${path}: GitHub answered ${res.status} ${(await res.text()).slice(0, 200)}`);
  }
  return res.status === 204 ? null : res.json().catch(() => null);
}

const dispatch = (env, workflow, inputs) =>
  github(env, "POST", `/actions/workflows/${workflow}/dispatches`, { ref: "main", inputs: inputs || {} });

async function recentRuns(env, workflow, n) {
  const doc = await github(env, "GET", `/actions/workflows/${workflow}/runs?per_page=${n}`);
  return ((doc && doc.workflow_runs) || []).map((r) => ({
    started: r.created_at, event: r.event, status: r.status, conclusion: r.conclusion,
    url: r.html_url,
  }));
}

// ---------------------------------------------------------------------------
// AI usage (1.2): the newest "ai-usage" artifact of the hourly run, for this page only
// ---------------------------------------------------------------------------

const AI_ZIP_MAX = 512 * 1024;           // the zip as downloaded
const AI_JSON_MAX = 256 * 1024;          // the file inside
const AI_OUTCOMES = ["ok", "429", "404", "503", "timeout", "error"];
const AI_LEVELS = ["ok", "warn", "bad"];

const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

// The first file of a zip (GitHub artifacts hold one file here), read from the central directory.
async function unzipFirst(buf) {
  const b = new Uint8Array(buf);
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65535); i--) {
    if (u32(b, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a zip file");
  const cd = u32(b, eocd + 16);
  if (cd + 46 > b.length || u32(b, cd) !== 0x02014b50) throw new Error("zip directory not found");
  const method = u16(b, cd + 10), size = u32(b, cd + 20), full = u32(b, cd + 24), local = u32(b, cd + 42);
  if (full > AI_JSON_MAX) throw new Error("file in the zip is too large");
  if (local + 30 > b.length || u32(b, local) !== 0x04034b50) throw new Error("zip entry not found");
  const start = local + 30 + u16(b, local + 26) + u16(b, local + 28);
  if (start + size > b.length) throw new Error("zip entry is cut short");
  const data = b.subarray(start, start + size);
  if (method === 0) return new TextDecoder().decode(data);
  if (method !== 8) throw new Error("unknown zip compression");
  const out = new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw")));
  const text = await out.text();
  if (text.length > AI_JSON_MAX) throw new Error("file in the zip is too large");
  return text;
}

const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : "");
const num = (v) => (typeof v === "number" && isFinite(v) ? v : null);

// Only the known fields, with their types: the page shows these and nothing else.
function cleanAi(doc) {
  if (!doc || typeof doc !== "object" || doc.format !== 1) throw new Error("unknown AI usage format");
  const line = (t) => {
    const o = { provider: str(t.provider, 20), model: str(t.model, 80), job: str(t.job, 30), calls: num(t.calls),
                items: num(t.items), rejected: num(t.rejected), tokens: num(t.tokens), avg_seconds: num(t.avg_seconds),
                last_ok: str(t.last_ok, 30), remaining_requests: num(t.remaining_requests),
                remaining_tokens: num(t.remaining_tokens) };
    for (const k of AI_OUTCOMES) o[k] = num(t[k]);
    return o;
  };
  const list = (v, n) => (Array.isArray(v) ? v.slice(0, n).filter((x) => x && typeof x === "object") : []);
  const level = (v) => (AI_LEVELS.includes(v) ? v : "warn");
  return {
    generated: str(doc.generated, 30), days: num(doc.days),
    today: list(doc.today, 50).map(line), week: list(doc.week, 50).map(line),
    budget: list(doc.budget, 20).map((b) => ({ name: str(b.name, 80), used: num(b.used), limit: num(b.limit),
                                               share: num(b.share), level: level(b.level) })),
    checks: list(doc.checks, 10).map((c) => ({ level: level(c.level), name: str(c.name, 40), text: str(c.text, 300) })),
  };
}

async function aiUsage(env) {
  const doc = await github(env, "GET", "/actions/artifacts?name=ai-usage&per_page=1");
  const a = doc && Array.isArray(doc.artifacts) ? doc.artifacts[0] : null;
  if (!a) return { none: true };
  if (a.expired) return { none: true };
  if (num(a.size_in_bytes) > AI_ZIP_MAX) throw new Error("AI usage artifact is too large");
  // GitHub answers with a redirect to short-lived storage; the token is sent to GitHub only.
  const first = await fetch(`https://api.github.com/repos/${repoOf(env)}/actions/artifacts/${Number(a.id)}/zip`, {
    headers: { Authorization: `Bearer ${env.GITHUB_TOKEN}`, Accept: "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "threatlens-trigger" },
    redirect: "manual",
  });
  const where = first.headers.get("Location");
  if (first.status < 300 || first.status > 399 || !where || !where.startsWith("https://")) {
    throw new Error(`GitHub answered ${first.status} for the AI usage file`);
  }
  const res = await fetch(where, { headers: { "User-Agent": "threatlens-trigger" } });
  if (!res.ok) throw new Error(`AI usage download failed (${res.status})`);
  const buf = await res.arrayBuffer();
  if (buf.byteLength > AI_ZIP_MAX) throw new Error("AI usage artifact is too large");
  return { ...cleanAi(JSON.parse(await unzipFirst(buf))), created: str(a.created_at, 30) };
}

// ---------------------------------------------------------------------------
// State (KV)
// ---------------------------------------------------------------------------

async function getPaused(env) {
  if (!env.STATE) return null;
  const raw = await env.STATE.get("paused");
  return raw ? JSON.parse(raw) : null;
}

async function addLog(env, action, ok, detail) {
  const raw = await env.STATE.get("log");
  const log = raw ? JSON.parse(raw) : [];
  log.unshift({ at: new Date().toISOString(), action, ok, detail: String(detail || "").slice(0, 300) });
  await env.STATE.put("log", JSON.stringify(log.slice(0, LOG_KEEP)));
}

// ---------------------------------------------------------------------------
// Admin actions
// ---------------------------------------------------------------------------

async function getCorrections(env) {
  const raw = await env.STATE.get("corrections");
  return raw ? JSON.parse(raw) : {};
}

function itemIdOf(value) {
  let id = String(value || "").trim();
  if (/^CVE-\d{4}-\d{4,7}$/i.test(id)) id = "cve:" + id.toUpperCase();     // a bare CVE number is fine
  if (!ITEM_ID.test(id)) throw new HttpError(400, "Item id must look like cve:CVE-2026-1234 (or just the CVE number).");
  return id;
}

const tagsOf = (v) => (Array.isArray(v) ? CATEGORIES.filter((c) => v.includes(c)) : []);

async function saveCorrection(env, body) {
  const id = itemIdOf(body.id);
  const add = tagsOf(body.add), remove = tagsOf(body.remove);
  if (!add.length && !remove.length) throw new HttpError(400, "Choose at least one category to add or remove.");
  if (add.some((c) => remove.includes(c))) throw new HttpError(400, "A category cannot be added and removed.");
  const all = await getCorrections(env);
  if (!Object.hasOwn(all, id) && Object.keys(all).length >= MAX_CORRECTIONS) {
    throw new HttpError(400, "Too many corrections saved: download them and clear old ones first.");
  }
  const reason = reasonOf(body);
  all[id] = { add, remove, ...(reason ? { reason } : {}), at: new Date().toISOString() };
  await env.STATE.put("corrections", JSON.stringify(all));
  await addLog(env, "correct-tags", true, id + (add.length ? " +" + add.join(", +") : "") + (remove.length ? " -" + remove.join(", -") : ""));
  return { corrections: all };
}

async function dropCorrection(env, body) {
  const id = itemIdOf(body.id);
  const all = await getCorrections(env);
  if (!Object.hasOwn(all, id)) throw new HttpError(404, "No saved correction for " + id + ".");
  delete all[id];
  await env.STATE.put("corrections", JSON.stringify(all));
  await addLog(env, "drop-correction", true, id);
  return { corrections: all };
}

async function pause(env, reason) {
  await env.STATE.put("paused", JSON.stringify({ since: new Date().toISOString(), reason }));
  const errors = [];
  for (const wf of PAUSABLE) {
    try { await github(env, "PUT", `/actions/workflows/${wf}/disable`); } catch (e) { errors.push(e.message); }
  }
  await addLog(env, "pause", errors.length === 0, errors.join("; ") || reason);
  return { paused: true, errors };
}

async function resume(env, reason) {
  const errors = [];
  for (const wf of PAUSABLE) {
    try { await github(env, "PUT", `/actions/workflows/${wf}/enable`); } catch (e) { errors.push(e.message); }
  }
  if (errors.length === 0) {
    await env.STATE.delete("paused");
    try { await dispatch(env, "update.yml"); } catch (e) { errors.push(`catch-up run: ${e.message}`); }
  }
  await addLog(env, "resume", errors.length === 0, errors.join("; ") || reason);
  return { paused: errors.length > 0, errors };
}

async function runNow(env, workflow, inputs, action, reason) {
  if (await getPaused(env)) throw new HttpError(409, "Paused: resume first.");
  let error = null;
  try { await dispatch(env, workflow, inputs); } catch (e) { error = e.message; }
  await addLog(env, action, !error, error || reason);
  if (error) throw new HttpError(502, error);
  return { started: workflow };
}

// ---------------------------------------------------------------------------
// Login, sessions, lockout
// ---------------------------------------------------------------------------

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function samePassword(given, expected) {
  const [a, b] = [await sha256(given), await sha256(expected)];   // equal length, compared in full
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sessionKey(env) {
  return crypto.subtle.importKey("raw", await sha256(`session:${env.ADMIN_PASSWORD}`),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function newSession(env, now) {
  const exp = String(now + SESSION_MS);
  const sig = await crypto.subtle.sign("HMAC", await sessionKey(env), enc.encode(exp));
  return `${exp}.${hex(sig)}`;
}

async function validSession(env, header, now) {
  const m = /^Bearer (\d{10,16})\.([0-9a-f]{64})$/.exec(header || "");
  if (!m || Number(m[1]) < now) return false;
  const sig = new Uint8Array(m[2].match(/../g).map((h) => parseInt(h, 16)));
  return crypto.subtle.verify("HMAC", await sessionKey(env), sig, enc.encode(m[1]));
}

async function locked(env, ip) {
  const [mine, all] = await Promise.all([env.STATE.get(`fail:${ip}`), env.STATE.get("fail:all")]);
  return Number(mine || 0) >= MAX_FAILS_IP || Number(all || 0) >= MAX_FAILS_ALL;
}

async function countFail(env, ip) {
  for (const key of [`fail:${ip}`, "fail:all"]) {
    const n = Number((await env.STATE.get(key)) || 0) + 1;
    await env.STATE.put(key, String(n), { expirationTtl: LOCK_S });
  }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

const PAGE_HEADERS = {
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { ...PAGE_HEADERS, "Content-Type": "application/json" } });
const text = (body, type) => new Response(body, { headers: { ...PAGE_HEADERS, "Content-Type": type } });

async function readBody(request) {
  if ((request.headers.get("Content-Type") || "").split(";")[0] !== "application/json") {
    throw new HttpError(415, "JSON only");
  }
  const body = await request.json().catch(() => null);
  if (!body || typeof body !== "object") throw new HttpError(400, "bad request");
  return body;
}

const reasonOf = (body) => String(body.reason || "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, 200);

async function handleApi(request, env, path, now) {
  if (request.method !== "POST") throw new HttpError(405, "POST only");
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const body = await readBody(request);

  if (path === "/admin/api/login") {
    if (await locked(env, ip)) throw new HttpError(429, "Too many wrong passwords: try again in an hour.");
    if (typeof body.password !== "string" || !(await samePassword(body.password, env.ADMIN_PASSWORD))) {  // pragma: allowlist secret
      await countFail(env, ip);
      await addLog(env, "login", false, "wrong password");
      throw new HttpError(401, "Wrong password.");
    }
    return { token: await newSession(env, now), expires_in_s: SESSION_MS / 1000 };
  }

  if (!(await validSession(env, request.headers.get("Authorization"), now))) {
    throw new HttpError(401, "Session expired: log in again.");
  }
  switch (path) {
    case "/admin/api/status": {
      const [paused, log, updates, backups, ai] = await Promise.all([
        getPaused(env), env.STATE.get("log"),
        recentRuns(env, "update.yml", 5).catch((e) => ({ error: e.message })),
        recentRuns(env, "backup.yml", 5).catch((e) => ({ error: e.message })),
        aiUsage(env).catch((e) => ({ error: e.message.slice(0, 200) })),
      ]);
      return { paused, log: log ? JSON.parse(log) : [], updates, backups, ai };
    }
    case "/admin/api/pause":
      if (body.confirm !== "PAUSE") throw new HttpError(400, "Type PAUSE to confirm.");
      return pause(env, reasonOf(body));
    case "/admin/api/resume":
      if (body.confirm !== "RESUME") throw new HttpError(400, "Type RESUME to confirm.");
      return resume(env, reasonOf(body));
    case "/admin/api/backup": {
      const kind = body.kind === "full" ? "full" : body.kind === "state" ? "state" : null;
      if (!kind) throw new HttpError(400, "kind must be full or state");
      return runNow(env, "backup.yml", { kind }, `backup-${kind}`, reasonOf(body));
    }
    case "/admin/api/update":
      return runNow(env, "update.yml", {}, "update-now", reasonOf(body));
    case "/admin/api/corrections":
      return { corrections: await getCorrections(env), categories: CATEGORIES, format: CORRECTIONS_FORMAT };
    case "/admin/api/correct":
      return saveCorrection(env, body);
    case "/admin/api/uncorrect":
      return dropCorrection(env, body);
    default:
      throw new HttpError(404, "Not found");
  }
}

export default {
  async scheduled(event, env) {
    const job = Object.hasOwn(JOBS, event.cron) ? JOBS[event.cron] : null;   // not "__proto__" & co.
    if (!job) throw new Error(`no job for cron "${event.cron}"`);
    const paused = await getPaused(env);
    if (paused) {
      console.log(`paused since ${paused.since}: ${job.workflow} not started`);
      return;
    }
    await dispatch(env, job.workflow, job.inputs);   // a thrown error marks the cron event as failed
    console.log(`${job.workflow} started (${event.cron})`);
  },

  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    const adminOn = Boolean(env.ADMIN_PASSWORD && env.STATE && env.ADMIN_PASSWORD.length >= 20);
    if (!adminOn || !path.startsWith("/admin")) {
      return new Response("Not found", { status: 404 });        // the public address starts nothing
    }
    if (request.method === "GET" && path === "/admin") return text(ADMIN_HTML, "text/html; charset=utf-8");
    if (request.method === "GET" && path === "/admin.js") return text(ADMIN_JS, "text/javascript; charset=utf-8");
    if (request.method === "GET" && path === "/admin-theme.js") return text(ADMIN_THEME_JS, "text/javascript; charset=utf-8");
    if (request.method === "GET" && path === "/admin.css") return text(ADMIN_CSS, "text/css; charset=utf-8");
    if (!path.startsWith("/admin/api/")) return new Response("Not found", { status: 404 });
    try {
      return json(await handleApi(request, env, path, Date.now()));
    } catch (e) {
      return json({ error: e instanceof HttpError ? e.message : "Server error" }, e.status || 500);
    }
  },
};

// ---------------------------------------------------------------------------
// Admin page (served by this Worker; no inline code, no outside resources)
// ---------------------------------------------------------------------------

const ADMIN_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex">
<title>ThreatLens admin</title><script src="/admin-theme.js"></script><link rel="stylesheet" href="/admin.css"><script src="/admin.js" defer></script>
</head><body>
<header><b>ThreatLens admin</b><span class="tools"><label class="tiny">Theme <select id="theme"><option value="auto">Automatic</option><option value="light">Light</option><option value="dark">Dark</option><option value="comic">Comic</option></select></label><button id="logout" class="link hidden" type="button">Log out</button></span></header>
<main>
  <section id="login" class="card">
    <h1>Log in</h1>
    <label>Admin password <input id="password" type="password" autocomplete="current-password"></label>
    <button id="login-btn" type="button">Log in</button>
  </section>
  <section id="panel" class="hidden">
    <div id="state" class="card state"></div>
    <div class="card">
      <h2>Service</h2>
      <label>Reason (optional, kept in the log) <input id="reason" maxlength="200"></label>
      <div class="row"><button id="pause-btn" class="danger" type="button">Pause everything</button>
        <button id="resume-btn" class="hidden" type="button">Resume everything</button></div>
    </div>
    <div class="card">
      <h2>Run now</h2>
      <div class="row">
        <button id="update-btn" type="button">Update now</button>
        <button id="backup-state-btn" type="button">Quick backup (state)</button>
        <button id="backup-full-btn" type="button">Full backup</button>
      </div>
      <p class="tiny">Restore is not here on purpose: it replaces the database and needs the backup passphrase. Use docs/backup.md on the computer.</p>
    </div>
    <div class="card">
      <h2>Tag corrections</h2>
      <p class="tiny">Fix the categories of one item. Saved here only: the site changes after you download the file and it is added to the repository in a reviewed pull request (then maintenance task retag-corrections).</p>
      <label>Item id or CVE number <input id="fix-id" maxlength="170" placeholder="CVE-2026-1234" autocomplete="off"></label>
      <div id="fix-cats" class="fixcats"></div>
      <label>Why (optional, kept with the correction) <input id="fix-reason" maxlength="200"></label>
      <div class="row"><button id="fix-save" type="button">Save correction</button>
        <button id="fix-download" type="button">Download corrections file</button></div>
      <ul id="fixes" class="runs"></ul>
    </div>
    <div class="card"><h2>AI usage</h2>
      <p class="tiny" id="ai-when"></p>
      <ul id="ai-checks" class="runs"></ul>
      <div id="ai-budget" class="bars"></div>
      <div class="tablewrap"><table id="ai-table" class="aitable"></table></div>
      <p class="tiny">This copy's own AI calls (hourly summaries, weekly email), counts only. A reader's own key in the page is not counted here. Free limits: variable AI_LIMITS.</p>
    </div>
    <div class="card"><h2>Last hourly updates</h2><ul id="updates" class="runs"></ul></div>
    <div class="card"><h2>Last backups</h2><ul id="backups" class="runs"></ul></div>
    <div class="card"><h2>Action log</h2><ul id="log" class="runs"></ul></div>
  </section>
  <p id="msg" class="msg" role="status" aria-live="polite"></p>
</main>
<dialog id="confirm"><p id="confirm-text"></p>
  <p class="tiny">Type <b id="confirm-word"></b> to confirm.</p>
  <input id="confirm-input" autocomplete="off" aria-label="Confirmation word">
  <div class="row"><button id="confirm-cancel" type="button">Cancel</button>
    <button id="confirm-ok" class="danger" type="button">Confirm</button></div>
</dialog>
</body></html>`;

const ADMIN_CSS = `
:root{color-scheme:light dark;--bg:#f4f4f2;--card:#fcfcfb;--line:#dcdbd6;--text:#0b0b0b;--muted:#52514e;--accent:#266cc1;--accent-fill:#266cc1;--bad-fill:#c43737;--ok:#0a7e0a;--warn:#956000;--bad:#c43737;--ok-line:#0c9e0c;--warn-line:#bd7a00}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]):not([data-theme="comic"]){--bg:#121211;--card:#1a1a19;--line:#33332f;--text:#f0efec;--muted:#c3c2b7;--accent:#3f8be6;--accent-fill:#3277ca;--bad-fill:#c43737;--ok:#3fbf3f;--warn:#f0a92c;--bad:#ef5a5a;--ok-line:#3fbf3f;--warn-line:#f0a92c}}
/* Same palette as the ThreatLens pages (docs/display.md): text 4.5:1, white on buttons 4.5:1. */
:root[data-theme="dark"]{color-scheme:dark;--bg:#121211;--card:#1a1a19;--line:#33332f;--text:#f0efec;--muted:#c3c2b7;--accent:#3f8be6;--accent-fill:#3277ca;--bad-fill:#c43737;--ok:#3fbf3f;--warn:#f0a92c;--bad:#ef5a5a;--ok-line:#3fbf3f;--warn-line:#f0a92c}
:root[data-theme="comic"]{color-scheme:light;--bg:#fff4d6;--card:#fff;--line:#141414;--text:#141414;--muted:#2b2b2b;--accent:#1645a8;--accent-fill:#1645a8;--bad-fill:#c8102e;--ok:#0d6b33;--warn:#8a4f00;--bad:#b00d27;--ok-line:#129a4a;--warn-line:#e08a00}
:root[data-theme="comic"] body{background-image:radial-gradient(circle at 1px 1px,rgba(20,20,20,.09) 1.2px,transparent 1.7px);background-size:9px 9px}
:root[data-theme="comic"] header{background:#ffd23f;border-bottom:4px solid var(--line)}
:root[data-theme="comic"] header b,:root[data-theme="comic"] h1,:root[data-theme="comic"] h2,:root[data-theme="comic"] button,:root[data-theme="comic"] .state b{font-family:Impact,"Roboto Condensed","Arial Narrow","Liberation Sans Narrow","DejaVu Sans Condensed","Arial Black",sans-serif;font-weight:800;font-stretch:condensed;text-transform:uppercase;letter-spacing:.04em}
:root[data-theme="comic"] .card,:root[data-theme="comic"] dialog{border:3px solid var(--line);box-shadow:4px 4px 0 var(--line);border-radius:6px}
:root[data-theme="comic"] button:not(.link){border:2px solid var(--line);box-shadow:2px 2px 0 var(--line)}
:root[data-theme="comic"] .state{border-left:12px solid var(--ok-line)}:root[data-theme="comic"] .state.paused{border-left-color:var(--warn-line)}
header .tools{display:flex;gap:10px;align-items:center}header select{font:inherit;padding:4px 6px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--text)}

*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.45 system-ui,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--card)}
main{max-width:720px;margin:0 auto;padding:16px;display:grid;gap:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
h1,h2{margin:0 0 10px;font-size:16px}label{display:grid;gap:4px;margin-bottom:10px;color:var(--muted);font-size:13px}
input{font:inherit;padding:8px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
button{font:inherit;font-weight:600;padding:9px 14px;border-radius:8px;border:1px solid var(--line);background:var(--accent-fill);color:#fff;cursor:pointer}
button.danger{background:var(--bad-fill)}button.link{background:none;color:var(--accent);border:none;padding:0}
button:disabled{opacity:.5;cursor:wait}.row{display:flex;flex-wrap:wrap;gap:8px}
.hidden{display:none!important}.tiny{font-size:12px;color:var(--muted)}
.state{border-left:6px solid var(--ok-line)}.state.paused{border-left-color:var(--warn-line)}.state b{font-size:18px}
.runs{list-style:none;margin:0;padding:0;display:grid;gap:6px;font-size:13px}.runs li{display:flex;gap:8px;flex-wrap:wrap}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.msg{min-height:1.4em;color:var(--muted)}
dialog{border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--text);max-width:420px}
dialog input{width:100%;margin-bottom:12px}dialog::backdrop{background:rgba(0,0,0,.5)}
.fixcats{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:4px 16px;margin:10px 0}
.fixcats label{display:flex;justify-content:space-between;align-items:center;gap:8px;margin:0}
.fixcats select{width:auto}
.bars{display:grid;gap:6px;margin:10px 0}.bar-row{display:grid;grid-template-columns:minmax(120px,1.2fr) 2fr auto;gap:8px;align-items:center;font-size:13px}
.bar{height:10px;border:1px solid var(--line);border-radius:6px;overflow:hidden}.bar .fill{height:100%;background:var(--ok-line)}
.bar-row.lvl-warn .fill{background:var(--warn-line)}.bar-row.lvl-bad .fill{background:var(--bad)}.bar-row.lvl-bad .bar-pct{color:var(--bad)}
.tablewrap{overflow-x:auto}.aitable{border-collapse:collapse;font-size:12px;width:100%}
.aitable th,.aitable td{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;white-space:nowrap}
.runs li b{font-weight:600}
`;

const ADMIN_THEME_JS = `"use strict";
// Theme for the admin page, kept in this browser only; applied before the page is drawn.
(() => {
  const KEY = "threatlens-admin-theme", OK = ["auto", "light", "dark", "comic"];
  let t = "auto";
  try { const v = localStorage.getItem(KEY); if (OK.includes(v)) t = v; } catch {}
  const apply = (v) => { if (v === "auto") document.documentElement.removeAttribute("data-theme"); else document.documentElement.setAttribute("data-theme", v); };
  apply(t);
  document.addEventListener("DOMContentLoaded", () => {
    const sel = document.getElementById("theme");
    if (!sel) return;
    sel.value = t;
    sel.addEventListener("change", () => { const v = OK.includes(sel.value) ? sel.value : "auto"; apply(v); try { localStorage.setItem(KEY, v); } catch {} });
  });
})();
`;

const ADMIN_JS = `"use strict";
// Values from the API are only ever set with textContent; links only if https://github.com/.
let token = null;
let pending = null;
const $ = (id) => document.getElementById(id);
const el = (tag, cls, txt) => { const n = document.createElement(tag); if (cls) n.className = cls; if (txt != null) n.textContent = String(txt); return n; };
const when = (iso) => { const t = Date.parse(iso); return isNaN(t) ? "" : new Date(t).toLocaleString(); };
function msg(text, cls) { const m = $("msg"); m.textContent = text || ""; m.className = "msg " + (cls || ""); }

async function api(path, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch("/admin/api/" + path, { method: "POST", headers, body: JSON.stringify(body || {}) });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "login") { token = null; show(false); }
  if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}

function show(loggedIn) {
  $("login").classList.toggle("hidden", loggedIn);
  $("panel").classList.toggle("hidden", !loggedIn);
  $("logout").classList.toggle("hidden", !loggedIn);
}

function runList(id, runs) {
  const ul = $(id); ul.replaceChildren();
  if (!Array.isArray(runs)) { ul.append(el("li", "bad", "Could not read from GitHub: " + ((runs && runs.error) || "error"))); return; }
  if (!runs.length) { ul.append(el("li", "tiny", "none yet")); return; }
  for (const r of runs) {
    const li = el("li");
    const result = r.status === "completed" ? r.conclusion : r.status;
    li.append(el("span", result === "success" ? "ok" : r.status === "completed" ? "bad" : "warn", result));
    li.append(el("span", null, when(r.started)), el("span", "tiny", r.event));
    if (typeof r.url === "string" && r.url.startsWith("https://github.com/")) {
      const a = el("a", null, "log"); a.href = r.url; a.target = "_blank"; a.rel = "noopener noreferrer"; li.append(a);
    }
    ul.append(li);
  }
}

function render(s) {
  const st = $("state"); st.replaceChildren();
  st.classList.toggle("paused", Boolean(s.paused));
  if (s.paused) {
    st.append(el("b", null, "Paused"), el("div", null, "Since " + when(s.paused.since) + (s.paused.reason ? " · " + s.paused.reason : "")),
      el("div", "tiny", "Hourly update and nightly backup are stopped. Nothing is lost: Resume catches up."));
  } else {
    st.append(el("b", null, "Running"), el("div", "tiny", "Hourly update at :07 and nightly backup at 02:23 UTC are on."));
  }
  $("pause-btn").classList.toggle("hidden", Boolean(s.paused));
  $("resume-btn").classList.toggle("hidden", !s.paused);
  for (const id of ["update-btn", "backup-state-btn", "backup-full-btn"]) $(id).disabled = Boolean(s.paused);
  runList("updates", s.updates); runList("backups", s.backups);
  renderAi(s.ai);
  const log = $("log"); log.replaceChildren();
  for (const e of s.log || []) {
    const li = el("li"); li.append(el("span", e.ok ? "ok" : "bad", e.ok ? "ok" : "failed"), el("span", null, e.action),
      el("span", null, when(e.at)), el("span", "tiny", e.detail)); log.append(li);
  }
  if (!(s.log || []).length) log.append(el("li", "tiny", "no actions yet"));
}

// AI usage (1.2). Every value goes in with textContent.
function renderAi(ai) {
  const checks = $("ai-checks"), bars = $("ai-budget"), table = $("ai-table");
  checks.replaceChildren(); bars.replaceChildren(); table.replaceChildren();
  if (!ai || ai.error) { checks.append(el("li", "bad", "Could not read the AI usage file: " + ((ai && ai.error) || "error"))); $("ai-when").textContent = ""; return; }
  if (ai.none) { checks.append(el("li", "tiny", "No AI usage file yet (it comes with the next hourly run).")); $("ai-when").textContent = ""; return; }
  $("ai-when").textContent = "From the hourly run of " + when(ai.generated || ai.created) + ".";
  const word = { ok: "OK", warn: "Warning", bad: "Problem" };
  for (const c of ai.checks || []) {
    const li = el("li"); li.append(el("span", c.level, word[c.level] || c.level), el("b", null, c.name), el("span", null, c.text)); checks.append(li);
  }
  for (const b of ai.budget || []) {
    const row = el("div", "bar-row lvl-" + b.level);
    const bar = el("div", "bar"); const fill = el("div", "fill");
    fill.style.width = Math.min(100, Math.max(0, (b.share || 0) * 100)) + "%"; bar.append(fill);
    row.append(el("span", "bar-name", b.name), bar, el("span", "bar-pct", Math.round((b.share || 0) * 100) + " % (" + b.used + " of " + b.limit + ")"));
    bars.append(row);
  }
  const head = ["Model", "Job", "Calls", "OK", "Busy 503", "Limit 429", "Not found 404", "Timeout", "Other error", "Rejected", "Avg s", "Last OK", "Left today"];
  const tr = el("tr"); for (const h of head) tr.append(el("th", null, h)); table.append(tr);
  if (!(ai.today || []).length) { const r = el("tr"); const td = el("td", "tiny", "No AI calls in the last 24 hours."); td.colSpan = head.length; r.append(td); table.append(r); }
  for (const t of ai.today || []) {
    const r = el("tr");
    const left = t.remaining_requests == null ? "—" : t.remaining_requests + " requests" + (t.remaining_tokens == null ? "" : ", " + t.remaining_tokens + " tokens/min");
    const cells = [t.provider + " · " + t.model, t.job, t.calls, t.ok, t["503"], t["429"], t["404"], t.timeout, t.error, t.rejected,
                   t.avg_seconds, t.last_ok ? when(t.last_ok) : "never", left];
    cells.forEach((v, i) => {
      const td = el("td", null, v == null ? "—" : v);
      if ((i === 4 && v > 0) || (i === 7 && v > 0)) td.className = "warn";
      if ((i === 5 || i === 6) && v > 0) td.className = "bad";
      r.append(td);
    });
    table.append(r);
  }
}

async function refresh() { try { render(await api("status")); } catch (e) { msg(e.message, "bad"); } }

// Tag corrections
let fixes = { corrections: {}, categories: [], format: "" };
function fixCats() {
  const box = $("fix-cats"); box.replaceChildren();
  for (const c of fixes.categories) {
    const lab = el("label", null, c); const sel = document.createElement("select"); sel.dataset.cat = c;
    for (const [v, t] of [["", "keep"], ["add", "add"], ["remove", "remove"]]) { const o = el("option", null, t); o.value = v; sel.append(o); }
    lab.append(sel); box.append(lab);
  }
}
function fixList() {
  const ul = $("fixes"); ul.replaceChildren();
  const ids = Object.keys(fixes.corrections).sort();
  if (!ids.length) { ul.append(el("li", "tiny", "no corrections saved")); return; }
  for (const id of ids) {
    const f = fixes.corrections[id]; const li = el("li");
    const change = (f.add || []).map((c) => "+" + c).concat((f.remove || []).map((c) => "-" + c)).join(", ");
    const drop = el("button", "link", "delete"); drop.type = "button";
    drop.addEventListener("click", async () => {
      try { fixes.corrections = (await api("uncorrect", { id })).corrections; fixList(); msg("Correction deleted.", "ok"); }
      catch (e) { msg(e.message, "bad"); }
    });
    li.append(el("span", null, id), el("span", null, change), el("span", "tiny", (f.reason ? f.reason + " · " : "") + when(f.at)), drop);
    ul.append(li);
  }
}
async function loadFixes() {
  try { fixes = await api("corrections"); fixCats(); fixList(); } catch (e) { msg(e.message, "bad"); }
}

function ask(text, word, action) {
  pending = action; $("confirm-text").textContent = text; $("confirm-word").textContent = word;
  $("confirm-input").value = ""; $("confirm").showModal(); $("confirm-input").focus();
}

async function act(path, body, done) {
  const buttons = document.querySelectorAll("button"); buttons.forEach((b) => (b.disabled = true));
  msg("Working…");
  try { const r = await api(path, body); msg(done + ((r.errors && r.errors.length) ? " With errors: " + r.errors.join("; ") : ""), (r.errors && r.errors.length) ? "bad" : "ok"); }
  catch (e) { msg(e.message, "bad"); }
  buttons.forEach((b) => (b.disabled = false)); await refresh();
}

document.addEventListener("DOMContentLoaded", () => {
  const reason = () => $("reason").value;
  $("login-btn").addEventListener("click", async () => {
    try { const r = await api("login", { password: $("password").value }); token = r.token; $("password").value = ""; show(true); msg(""); refresh(); loadFixes(); }
    catch (e) { msg(e.message, "bad"); }
  });
  $("password").addEventListener("keydown", (e) => { if (e.key === "Enter") $("login-btn").click(); });
  $("logout").addEventListener("click", () => { token = null; show(false); msg("Logged out."); });
  $("pause-btn").addEventListener("click", () => ask(
    "Are you sure? The hourly update and the nightly backup will stop on GitHub and Cloudflare until you resume. Nothing is deleted.",
    "PAUSE", () => act("pause", { confirm: "PAUSE", reason: reason() }, "Paused.")));
  $("resume-btn").addEventListener("click", () => ask(
    "Resume everything? The update, backup and weekly summary workflows are switched back on and one catch-up update starts now.",
    "RESUME", () => act("resume", { confirm: "RESUME", reason: reason() }, "Resumed: a catch-up update has started.")));
  $("update-btn").addEventListener("click", () => act("update", { reason: reason() }, "Update started: it shows below in a minute."));
  $("backup-state-btn").addEventListener("click", () => act("backup", { kind: "state", reason: reason() }, "Quick backup started."));
  $("backup-full-btn").addEventListener("click", () => ask(
    "Start a full backup now? It takes about 2 minutes and replaces the oldest full backup if 4 are kept.",
    "BACKUP", () => act("backup", { kind: "full", reason: reason() }, "Full backup started.")));
  $("fix-save").addEventListener("click", async () => {
    const add = [], remove = [];
    for (const sel of $("fix-cats").querySelectorAll("select")) {
      if (sel.value === "add") add.push(sel.dataset.cat); else if (sel.value === "remove") remove.push(sel.dataset.cat);
    }
    try {
      fixes.corrections = (await api("correct", { id: $("fix-id").value, add, remove, reason: $("fix-reason").value })).corrections;
      fixList(); fixCats(); $("fix-id").value = ""; $("fix-reason").value = ""; msg("Correction saved.", "ok");
    } catch (e) { msg(e.message, "bad"); }
  });
  $("fix-download").addEventListener("click", () => {
    const file = { format: fixes.format, about: "Owner tag corrections from the admin page (docs/category-model.md).",
      corrections: fixes.corrections };
    const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2) + String.fromCharCode(10)], { type: "application/json" }));
    const a = el("a"); a.href = url; a.download = "tag-corrections.json"; document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    msg("Downloaded tag-corrections.json: add it to the repository by pull request.", "ok");
  });
  $("confirm-cancel").addEventListener("click", () => { pending = null; $("confirm").close(); });
  $("confirm-ok").addEventListener("click", () => {
    if ($("confirm-input").value.trim() !== $("confirm-word").textContent) { msg("The confirmation word does not match.", "bad"); return; }
    $("confirm").close(); const a = pending; pending = null; if (a) a();
  });
  setInterval(() => { if (token) refresh(); }, 60000);
});
`;
