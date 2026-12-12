// ThreatLens phone site: your own copy of the feed page on Cloudflare, behind your own password.
// Uploaded by `python -m threatlens.phone deploy` together with the phone edition of the data
// (threatlens/phone.py). Setup and rules: docs/phone-site.md.
//
// Bindings (set by the deploy, except the secret):
//   ASSETS         the page and the data files
//   STATE          KV namespace: failed-login counters
//   SITE_PASSWORD  secret, set once in the dashboard (Worker → Settings → Variables and Secrets):
//                  a long random password from your password manager, at least 16 characters
//
// Security:
// - Every request comes here first (run_worker_first): no file is served without a valid session.
// - The session is a signed cookie (HMAC-SHA256 with a key derived from the password), 30 days,
//   HttpOnly, Secure, SameSite=Lax, __Host- prefix. Changing the password logs every device out.
// - Wrong passwords lock the address for an hour after 5 tries, and everyone after 30 an hour.
// - The login form only accepts a POST from this site's own pages: Origin is this site, or, when
//   the browser sends "null" or nothing (Safari does for a page with Referrer-Policy no-referrer,
//   found 2026-12-01 on an iPhone), Sec-Fetch-Site says same-origin. The login and logout pages
//   use Referrer-Policy same-origin so browsers send the real Origin.
// - Without SITE_PASSWORD (or one shorter than 16 characters) or STATE, nothing is served.
// - The page gets the same Content-Security-Policy as the local viewer (threatlens/site.py), plus
//   HSTS and noindex. The site is only reading: GET and HEAD, no other method reaches the files.

const COOKIE = "__Host-tl_session";
const SESSION_S = 30 * 24 * 3600;
const LOCK_S = 3600;
const MAX_FAILS_IP = 5;
const MAX_FAILS_ALL = 30;
const MIN_PASSWORD = 16;
const MAX_FIELD = 200;
const enc = new TextEncoder();

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
  "connect-src 'self' https://generativelanguage.googleapis.com https://api.groq.com http://127.0.0.1:11434 http://localhost:11434; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const LOGIN_CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; " +
  "frame-ancestors 'none'";
const COMMON = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "Strict-Transport-Security": "max-age=31536000",
  "X-Robots-Tag": "noindex, nofollow",
};
const TYPES = {
  html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8",
  json: "application/json; charset=utf-8", xml: "application/rss+xml; charset=utf-8", svg: "image/svg+xml",
  woff2: "font/woff2",
};

// --- password and session ----------------------------------------------------------------------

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
  return crypto.subtle.importKey("raw", await sha256(`phone-session:${env.SITE_PASSWORD}`),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function newSession(env, nowS) {
  const exp = String(nowS + SESSION_S);
  return `${exp}.${hex(await crypto.subtle.sign("HMAC", await sessionKey(env), enc.encode(exp)))}`;
}

async function validSession(env, cookieHeader, nowS) {
  const m = new RegExp(`(?:^|;\\s*)${COOKIE}=(\\d{10,12})\\.([0-9a-f]{64})(?:;|$)`).exec(cookieHeader || "");
  if (!m || Number(m[1]) < nowS || Number(m[1]) > nowS + SESSION_S) return false;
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

// --- pages -------------------------------------------------------------------------------------

// Fixed messages only: nothing from the request is ever written into the page.
const MESSAGES = {
  wrong: "Wrong password.",
  locked: "Too many wrong tries. Wait an hour and try again.",
  bad: "That did not work. Open this page again and retry.",
  out: "You are logged out.",
};

function loginPage(status, msgKey) {
  const msg = MESSAGES[msgKey] ? `<p class="msg">${MESSAGES[msgKey]}</p>` : "";
  const body = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<title>ThreatLens: log in</title><style>
body{font:16px/1.5 system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#f4f5f7;color:#1b1f24}
@media (prefers-color-scheme:dark){body{background:#111418;color:#e6e8eb}form{background:#1b1f24!important}input{background:#111418;color:#e6e8eb}}
form{background:#fff;padding:24px;border-radius:10px;width:min(340px,90vw);box-shadow:0 2px 12px #0002}
h1{font-size:20px;margin:0 0 12px}label{display:block;margin-bottom:12px}
input{width:100%;box-sizing:border-box;font-size:16px;padding:10px;border:1px solid #888;border-radius:6px;margin-top:4px}
button{width:100%;font-size:16px;padding:10px;border:0;border-radius:6px;background:#c62828;color:#fff}
.msg{color:#c62828;font-weight:600}</style></head><body>
<form method="post" action="/login"><h1>ThreatLens</h1>${msg}
<label>Password<input type="password" name="password" autocomplete="current-password" maxlength="${MAX_FIELD}" required autofocus></label>
<button type="submit">Log in</button></form></body></html>`;
  return new Response(body, { status, headers: { ...COMMON, "Referrer-Policy": "same-origin", "Content-Security-Policy": LOGIN_CSP,
    "Content-Type": TYPES.html, "Cache-Control": "no-store" } });
}

const plain = (status, text) => new Response(text, { status, headers: { ...COMMON,
  "Content-Security-Policy": "default-src 'none'", "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } });

// Same-site form POST? Origin first; Sec-Fetch-Site (Safari 16.4+, Chrome, Firefox) when Origin is "null" or missing.
function fromThisSite(request, url) {
  const origin = request.headers.get("Origin");
  if (origin === url.origin) return true;
  if (origin && origin !== "null") return false;
  return request.headers.get("Sec-Fetch-Site") === "same-origin";
}

const redirect = (to, cookie) => {
  const h = new Headers({ ...COMMON, Location: to, "Cache-Control": "no-store" });
  if (cookie) h.append("Set-Cookie", cookie);
  return new Response(null, { status: 303, headers: h });
};

async function login(request, env, url, nowS) {
  if (!fromThisSite(request, url)) return loginPage(403, "bad");
  if ((request.headers.get("Content-Type") || "").split(";")[0].trim() !== "application/x-www-form-urlencoded") {
    return loginPage(415, "bad");
  }
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  if (await locked(env, ip)) return loginPage(429, "locked");
  const raw = await request.text();
  if (raw.length > 4 * MAX_FIELD) return loginPage(413, "bad");
  const given = new URLSearchParams(raw).get("password") || "";
  if (!given || given.length > MAX_FIELD || !(await samePassword(given, env.SITE_PASSWORD))) {
    await countFail(env, ip);
    return loginPage(401, "wrong");
  }
  return redirect("/", `${COOKIE}=${await newSession(env, nowS)}; Max-Age=${SESSION_S}; Path=/; Secure; HttpOnly; SameSite=Lax`);
}

async function serveFile(request, env, url) {
  const res = await env.ASSETS.fetch(request);
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(COMMON)) out.headers.set(k, v);
  out.headers.set("Content-Security-Policy", CSP);
  out.headers.set("Cache-Control", "private, no-cache");
  const ext = (url.pathname.match(/\.([a-z]+)$/) || [, url.pathname.endsWith("/") ? "html" : ""])[1];
  if (res.ok && TYPES[ext]) out.headers.set("Content-Type", TYPES[ext]);
  return out;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const nowS = Math.floor(Date.now() / 1000);
    if (typeof env.SITE_PASSWORD !== "string" || env.SITE_PASSWORD.length < MIN_PASSWORD || !env.STATE || !env.ASSETS) {  // pragma: allowlist secret (the variable name, not a value)
      return plain(503, "Not set up yet: add the SITE_PASSWORD secret (16+ characters) and the STATE KV binding. See docs/phone-site.md.");
    }
    if (url.pathname === "/login") {
      if (request.method === "POST") return login(request, env, url, nowS);
      if (request.method === "GET" || request.method === "HEAD") {
        return (await validSession(env, request.headers.get("Cookie"), nowS)) ? redirect("/") : loginPage(200);
      }
      return plain(405, "Method not allowed");
    }
    if (url.pathname === "/logout") {
      if (request.method !== "POST" || !fromThisSite(request, url)) {
        return new Response(`<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1"><title>Log out</title>
<form method="post" action="/logout"><button type="submit">Log out of ThreatLens on this device</button></form>`,
          { headers: { ...COMMON, "Referrer-Policy": "same-origin", "Content-Security-Policy": LOGIN_CSP, "Content-Type": TYPES.html, "Cache-Control": "no-store" } });
      }
      const res = loginPage(200, "out");
      res.headers.append("Set-Cookie", `${COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`);
      return res;
    }
    if (request.method !== "GET" && request.method !== "HEAD") return plain(405, "Method not allowed");
    if (!(await validSession(env, request.headers.get("Cookie"), nowS))) {
      const page = url.pathname === "/" || url.pathname.endsWith(".html");
      return page ? redirect("/login") : plain(401, "Log in first");
    }
    return serveFile(request, env, url);
  },
};
