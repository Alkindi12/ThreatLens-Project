"""Page audit (Stage 2 step 7): every screen x theme x contrast x width x text size.

Measures sideways overflow, tap targets under 24x24 px (WCAG 2.5.8; checkboxes inside a
label and links inside a sentence excepted), and the contrast of every visible text against
its nearest opaque background; saves screenshots. Read-only against a local viewer:

    python -m threatlens.site serve --data site/live --port 8010     # in another terminal
    python scripts/page_audit.py /tmp/audit-work [light,dark,comic]

Needs Chromium and the websocket-client package (Kali: python3-websocket). Developer tool,
not part of CI. Results: <work>/audit/report.json and PNGs; a summary is printed.
"""
import base64, json, subprocess, sys, time, urllib.request
import websocket
S = sys.argv[1]; OUT = f"{S}/audit"; __import__("os").makedirs(OUT, exist_ok=True)
p = subprocess.Popen(["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=9334",
                      "--remote-allow-origins=http://127.0.0.1:9334", f"--user-data-dir={S}/chr-audit", "about:blank"],
                     stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
MEASURE = r"""(() => {
  const vw = document.documentElement.clientWidth;
  const res = {overflow: document.documentElement.scrollWidth - vw, wide: [], small: [], lowContrast: []};
  const lum = (c) => { const m = c.match(/[\d.]+/g).map(Number); const f = (v) => { v/=255; return v<=0.03928? v/12.92 : Math.pow((v+0.055)/1.055,2.4); };
    return [0.2126*f(m[0])+0.7152*f(m[1])+0.0722*f(m[2]), m.length>3? m[3]:1]; };
  const bgOf = (el) => { for (let e = el; e; e = e.parentElement) { const b = getComputedStyle(e).backgroundColor; const a = b.match(/[\d.]+/g); if (a && (a.length<4 || +a[3] > 0.9)) return b; } return "rgb(255,255,255)"; };
  const name = (e) => (e.id ? "#"+e.id : e.tagName.toLowerCase()+(e.className && typeof e.className==="string" ? "."+e.className.trim().split(/\s+/).join(".") : "")) + " '" + (e.textContent||e.value||e.placeholder||"").trim().slice(0,30) + "'";
  for (const e of document.querySelectorAll("body *")) {
    const r = e.getBoundingClientRect(); if (!r.width || !r.height) continue;
    const st = getComputedStyle(e); if (st.visibility === "hidden" || st.display === "none") continue;
    if (r.right > vw + 1 && !e.closest(".refs, pre")) res.wide.push(name(e) + " right=" + Math.round(r.right));
    if (e.matches("button, a, input, select, summary, label.chip") && (r.height < 24 || r.width < 24) && !e.closest("footer .credits, .links, .refs, dd") && !(e.matches("input") && e.closest("label")) && !(e.matches("a") && e.parentElement.closest("p, li") && (e.parentElement.closest("p, li").textContent.trim().length > e.textContent.trim().length + 10)))
      res.small.push(name(e) + ` ${Math.round(r.width)}x${Math.round(r.height)}`);
    const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (own) { const [l1] = lum(st.color); const [l2] = lum(bgOf(e)); const ratio = (Math.max(l1,l2)+0.05)/(Math.min(l1,l2)+0.05);
      const big = parseFloat(st.fontSize) >= 24 || (parseFloat(st.fontSize) >= 18.66 && +st.fontWeight >= 700);
      if (ratio < (big ? 3 : 4.5) && !e.closest("[disabled]")) res.lowContrast.push(name(e) + " " + ratio.toFixed(2)); }
  }
  for (const k of ["wide","small","lowContrast"]) res[k] = [...new Set(res[k])].slice(0, 12);
  return res; })()"""
STATES = {
  "feed": "true",
  "filters-open": "document.getElementById('filter-box').open=true; document.getElementById('watch-box').open=true; true",
  "detail": "document.querySelector('#feed .card').click(); true",
}
try:
    for _ in range(50):
        try: tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9334/json")); break
        except Exception: time.sleep(0.2)
    ws = websocket.create_connection([t for t in tabs if t["type"] == "page"][0]["webSocketDebuggerUrl"], timeout=90)
    n = [0]
    def cmd(method, **params):
        n[0] += 1; ws.send(json.dumps({"id": n[0], "method": method, "params": params}))
        while True:
            m = json.loads(ws.recv())
            if m.get("id") == n[0]: return m.get("result", m)
    def ev(expr): return cmd("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)["result"].get("value")
    cmd("Page.enable"); cmd("Runtime.enable")
    report = {}
    themes = sys.argv[2].split(",") if len(sys.argv) > 2 else ["light", "dark", "comic"]
    for theme in themes:
      for contrast in ["normal", "high"] if theme != "comic" else ["normal"]:
        for width, text in [(390, "normal"), (390, "xlarge"), (1280, "normal")]:
          prefs = json.dumps({"theme": theme, "text": text, "contrast": contrast})
          script = f"try{{localStorage.setItem('threatlens-display', {json.dumps(prefs)})}}catch(e){{}}"
          sid = cmd("Page.addScriptToEvaluateOnNewDocument", source=script)["identifier"]
          cmd("Emulation.setDeviceMetricsOverride", width=width, height=844 if width < 600 else 900, deviceScaleFactor=1, mobile=width < 600)
          for page in ["index.html", "status.html"]:
            cmd("Page.navigate", url=f"http://127.0.0.1:8010/{page}")
            for _ in range(60):
              time.sleep(0.5)
              if ev("document.readyState") == "complete" and (page != "index.html" or ev("document.querySelectorAll('#feed .card').length")): break
            time.sleep(0.8)
            for state, js in (STATES.items() if page == "index.html" else [("status", "true")]):
              ev(js); time.sleep(0.6)
              key = f"{theme}/{contrast}/{width}/{text}/{state}"
              report[key] = ev(MEASURE)
              if contrast == "normal" and text == "normal" or state in ("filters-open",):
                open(f"{OUT}/{key.replace('/', '_')}.png", "wb").write(base64.b64decode(cmd("Page.captureScreenshot", format="png")["data"]))
          cmd("Page.removeScriptToEvaluateOnNewDocument", identifier=sid)
    json.dump(report, open(f"{OUT}/report.json", "w"), indent=1)
    bad = {k: v for k, v in report.items() if v["overflow"] > 0 or v["wide"] or v["small"] or v["lowContrast"]}
    print(len(report), "states;", len(bad), "with findings")
    agg = {}
    for k, v in bad.items():
        for kind in ("wide", "small", "lowContrast"):
            for item in v[kind]: agg.setdefault((kind, item.split(" '")[0] + (" " + item.rsplit(" ",1)[-1] if kind=="lowContrast" else "")), set()).add(k)
        if v["overflow"] > 0: agg.setdefault(("overflow", str(v["overflow"])), set()).add(k)
    for (kind, item), ks in sorted(agg.items()): print(f"{kind:12} {item:60} x{len(ks)}  e.g. {sorted(ks)[0]}")
finally:
    p.terminate()
