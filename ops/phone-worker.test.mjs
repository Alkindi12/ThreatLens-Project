// Tests for ops/phone-worker.js with fake static assets and a fake KV store.
// Run: node ops/phone-worker.test.mjs   (Node 18+; no packages)
import worker from "./phone-worker.js";

let passed = 0, failed = 0;
function check(cond, name) { if (cond) passed++; else { failed++; console.log("FAIL", name); } }

class FakeKV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, String(v)); }
}

const PASSWORD = "correct horse battery staple 2026!";  // pragma: allowlist secret (test value)
const ORIGIN = "https://threatlens-phone.someone.workers.dev";
const served = [];
const ASSETS = {
  async fetch(req) {
    served.push(new URL(req.url).pathname);
    const p = new URL(req.url).pathname;
    if (p === "/" || p === "/data/index.json") return new Response("file", { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    return new Response("nope", { status: 404 });
  },
};
const env = (over = {}) => ({ SITE_PASSWORD: PASSWORD, STATE: new FakeKV(), ASSETS, ...over });
const get = (path, cookie) => new Request(ORIGIN + path, { headers: cookie ? { Cookie: cookie } : {} });
const post = (path, body, { origin = ORIGIN, ip = "1.2.3.4", type = "application/x-www-form-urlencoded", cookie, site } = {}) =>
  new Request(ORIGIN + path, { method: "POST", body, headers: {
    "Content-Type": type, "CF-Connecting-IP": ip, ...(origin ? { Origin: origin } : {}), ...(cookie ? { Cookie: cookie } : {}),
    ...(site ? { "Sec-Fetch-Site": site } : {}) } });
const form = (pw) => new URLSearchParams({ password: pw }).toString();
const cookieOf = (res) => (res.headers.get("Set-Cookie") || "").split(";")[0];

// --- not set up: nothing is served ---------------------------------------------------------------
for (const [name, e] of [["no password", env({ SITE_PASSWORD: undefined })], ["short password", env({ SITE_PASSWORD: "short-pw" })],  // pragma: allowlist secret (test values)
                         ["no KV", env({ STATE: undefined })]]) {
  const r = await worker.fetch(get("/"), e);
  check(r.status === 503, `${name}: 503`);
}
check(!served.length, "nothing served while not set up");

// --- not logged in ---------------------------------------------------------------------------------
let e = env();
let r = await worker.fetch(get("/"), e);
check(r.status === 303 && r.headers.get("Location") === "/login", "page redirects to /login");
r = await worker.fetch(get("/data/index.json"), e);
check(r.status === 401, "data without a session: 401");
r = await worker.fetch(get("/data/index.json", "__Host-tl_session=9999999999.00"), e);
check(r.status === 401, "malformed cookie: 401");
r = await worker.fetch(get("/data/index.json", `__Host-tl_session=${Math.floor(Date.now() / 1000) + 1000}.${"a".repeat(64)}`), e);
check(r.status === 401, "forged signature: 401");
check(!served.length, "no file served before login");

r = await worker.fetch(get("/login"), e);
let html = await r.text();
check(r.status === 200 && html.includes('type="password"') && html.includes('action="/login"'), "login page");
check(r.headers.get("Content-Security-Policy").includes("form-action 'self'") && !html.includes("<script"), "login page: no script, own form only");
check(r.headers.get("X-Frame-Options") === "DENY" && r.headers.get("Strict-Transport-Security"), "login page: protective headers");

// --- login checks ----------------------------------------------------------------------------------
r = await worker.fetch(post("/login", form(PASSWORD), { origin: "https://evil.example" }), e);
check(r.status === 403 && !r.headers.get("Set-Cookie"), "foreign Origin refused");
r = await worker.fetch(post("/login", form(PASSWORD), { origin: null }), e);
check(r.status === 403, "missing Origin refused");
r = await worker.fetch(post("/login", form(PASSWORD), { origin: "null", site: "cross-site" }), e);
check(r.status === 403, "Origin null from another site refused");
r = await worker.fetch(post("/login", form(PASSWORD), { origin: "https://evil.example", site: "same-origin" }), e);
check(r.status === 403, "a foreign Origin is refused whatever Sec-Fetch-Site says");
check((await worker.fetch(get("/login"), e)).headers.get("Referrer-Policy") === "same-origin", "login page lets the browser send its Origin");
// iPhone Safari (2026-12-01): a same-site form POST came with Origin "null"; Sec-Fetch-Site tells it apart
r = await worker.fetch(post("/login", form(PASSWORD), { origin: "null", site: "same-origin", ip: "8.8.4.4" }), env());
check(r.status === 303 && cookieOf(r).startsWith("__Host-tl_session="), "Safari: Origin null + Sec-Fetch-Site same-origin logs in");
r = await worker.fetch(post("/login", form(PASSWORD), { origin: null, site: "same-origin", ip: "8.8.4.4" }), env());
check(r.status === 303, "no Origin + Sec-Fetch-Site same-origin logs in");
r = await worker.fetch(post("/login", JSON.stringify({ password: PASSWORD }), { type: "application/json" }), e);
check(r.status === 415, "JSON body refused");
r = await worker.fetch(post("/login", "password=" + "x".repeat(1000)), e);
check(r.status === 413, "oversized body refused");
r = await worker.fetch(post("/login", form("wrong password here")), e);
html = await r.text();
check(r.status === 401 && html.includes("Wrong password.") && !r.headers.get("Set-Cookie"), "wrong password: 401, no cookie");
r = await worker.fetch(post("/login", form("<script>alert(1)</script>")), e);
check(!(await r.text()).includes("<script>alert"), "typed text is never echoed into the page");

// --- lockout ---------------------------------------------------------------------------------------
e = env();
for (let i = 0; i < 5; i++) await worker.fetch(post("/login", form("nope nope nope nope"), { ip: "9.9.9.9" }), e);
r = await worker.fetch(post("/login", form(PASSWORD), { ip: "9.9.9.9" }), e);
check(r.status === 429 && !r.headers.get("Set-Cookie"), "5 wrong tries lock the address, even with the right password");
r = await worker.fetch(post("/login", form(PASSWORD), { ip: "5.5.5.5" }), e);
check(r.status === 303, "another address can still log in");
check(e.STATE.m.get("fail:9.9.9.9") === "5", "failures counted per address");
e = env();
for (let i = 0; i < 30; i++) await worker.fetch(post("/login", form("nope nope nope nope"), { ip: `10.0.0.${i}` }), e);
r = await worker.fetch(post("/login", form(PASSWORD), { ip: "7.7.7.7" }), e);
check(r.status === 429, "30 wrong tries in all lock everyone for an hour");

// --- logged in -------------------------------------------------------------------------------------
e = env();
r = await worker.fetch(post("/login", form(PASSWORD)), e);
const setCookie = r.headers.get("Set-Cookie") || "";
check(r.status === 303 && r.headers.get("Location") === "/", "right password: redirect to the page");
for (const part of ["__Host-tl_session=", "HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=2592000"]) {
  check(setCookie.includes(part), `cookie has ${part}`);
}
const cookie = cookieOf(r);
r = await worker.fetch(get("/data/index.json", `theme=dark; ${cookie}`), e);
check(r.status === 200 && (await r.text()) === "file", "data served with a session");
check(r.headers.get("Content-Type") === "application/json; charset=utf-8", "content type fixed by extension");
check(r.headers.get("Content-Security-Policy").startsWith("default-src 'none'; script-src 'self'"), "page CSP");
check(r.headers.get("Cache-Control") === "private, no-cache" && r.headers.get("X-Robots-Tag").includes("noindex"), "private, noindex");
r = await worker.fetch(get("/", cookie), e);
check(r.status === 200 && r.headers.get("Content-Type").startsWith("text/html"), "page served with a session");
r = await worker.fetch(get("/login", cookie), e);
check(r.status === 303 && r.headers.get("Location") === "/", "/login with a session goes to the page");
r = await worker.fetch(post("/data/index.json", "x", { cookie }), e);
check(r.status === 405, "POST to a file refused");

// another password = another key: old sessions stop working
r = await worker.fetch(get("/data/index.json", cookie), env({ SITE_PASSWORD: "a completely different password" }));  // pragma: allowlist secret (test values)
check(r.status === 401, "changing the password logs every device out");

// expired session
const old = Math.floor(Date.now() / 1000) - 10;
const realNow = Date.now;
Date.now = () => (old - 2592000 + 5) * 1000;
r = await worker.fetch(post("/login", form(PASSWORD)), e);
Date.now = realNow;
r = await worker.fetch(get("/data/index.json", cookieOf(r)), e);
check(r.status === 401, "expired session refused");

// --- logout ----------------------------------------------------------------------------------------
r = await worker.fetch(get("/logout", cookie), e);
check(r.status === 200 && (await r.text()).includes('method="post"') && !r.headers.get("Set-Cookie"), "GET /logout only shows a button");
r = await worker.fetch(post("/logout", "", { origin: "https://evil.example", cookie }), e);
check(!r.headers.get("Set-Cookie"), "cross-site logout ignored");
r = await worker.fetch(post("/logout", "", { cookie }), e);
check((r.headers.get("Set-Cookie") || "").includes("Max-Age=0") && (await r.text()).includes("logged out"), "logout clears the cookie");

console.log(`${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
