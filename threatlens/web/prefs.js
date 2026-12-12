// Display settings shared by the feed and status pages: theme, text size, contrast.
// Loaded in <head> without defer, so the chosen look applies before the page is drawn.
// Kept only in this browser (localStorage); the page works the same when storage is blocked.
"use strict";

(() => {
  const KEY = "threatlens-display";
  const OPTIONS = {
    theme: { label: "Theme", choices: [["auto", "Automatic"], ["light", "Light"], ["dark", "Dark"], ["comic", "Comic"], ["paper", "Newspaper"]] },
    text: { label: "Text size", choices: [["normal", "Normal"], ["large", "Large"], ["xlarge", "Extra large"]] },
    contrast: { label: "Contrast", choices: [["normal", "Normal"], ["high", "High"]] },
  };
  const DEFAULTS = { theme: "auto", text: "normal", contrast: "normal" };

  function load() {
    try {
      const saved = JSON.parse(localStorage.getItem(KEY) || "{}");
      const out = { ...DEFAULTS };
      for (const k of Object.keys(OPTIONS)) {
        if (OPTIONS[k].choices.some(([v]) => v === saved[k])) out[k] = saved[k];   // only known values
      }
      return out;
    } catch {
      return { ...DEFAULTS };
    }
  }

  function save(prefs) {
    try { localStorage.setItem(KEY, JSON.stringify(prefs)); } catch { /* storage blocked: still applied */ }
  }

  function apply(prefs) {
    const root = document.documentElement;
    if (prefs.theme === "auto") root.removeAttribute("data-theme"); else root.setAttribute("data-theme", prefs.theme);
    root.setAttribute("data-text", prefs.text);
    root.setAttribute("data-contrast", prefs.contrast);
  }

  let prefs = load();
  apply(prefs);

  function buildMenu() {
    const header = document.querySelector("header.top");
    if (!header) return;
    const wrap = document.createElement("div");
    wrap.className = "display";
    const button = document.createElement("button");
    button.type = "button";
    button.className = "display-btn";
    button.textContent = "Display";
    button.setAttribute("aria-expanded", "false");
    button.setAttribute("aria-controls", "display-panel");
    const panel = document.createElement("div");
    panel.id = "display-panel";
    panel.className = "display-panel hidden";
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-label", "Display settings");

    for (const [key, opt] of Object.entries(OPTIONS)) {
      const fs = document.createElement("fieldset");
      const legend = document.createElement("legend");
      legend.textContent = opt.label;
      fs.append(legend);
      for (const [value, text] of opt.choices) {
        const label = document.createElement("label");
        const input = document.createElement("input");
        input.type = "radio";
        input.name = `display-${key}`;
        input.value = value;
        input.checked = prefs[key] === value;
        input.addEventListener("change", () => {
          prefs = { ...prefs, [key]: value };
          apply(prefs);
          save(prefs);
        });
        label.append(input, document.createTextNode(` ${text}`));
        fs.append(label);
      }
      panel.append(fs);
    }
    const reset = document.createElement("button");
    reset.type = "button";
    reset.className = "display-reset";
    reset.textContent = "Reset to default";
    reset.addEventListener("click", () => {
      prefs = { ...DEFAULTS };
      apply(prefs);
      save(prefs);
      for (const input of panel.querySelectorAll("input")) input.checked = prefs[input.name.slice(8)] === input.value;
    });
    panel.append(reset);

    const close = () => { panel.classList.add("hidden"); button.setAttribute("aria-expanded", "false"); };
    button.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = panel.classList.toggle("hidden") === false;
      button.setAttribute("aria-expanded", String(open));
    });
    panel.addEventListener("click", (e) => e.stopPropagation());
    document.addEventListener("click", close);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });

    wrap.append(button, panel);
    header.append(wrap);              // always the far right of the header
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", buildMenu);
  else buildMenu();
})();
