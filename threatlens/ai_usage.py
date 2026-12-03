"""AI usage for the admin page (1.2): what the AI calls of this copy cost and how they went.

    python -m threatlens.ai_usage --out ai-usage.json    # each hourly run; read-only login

Reads the last 7 days of ai_calls (one row per model call, migration 008) and writes one small
JSON file that the hourly workflow keeps as a private run artifact (2 days). The Cloudflare admin
page (ops/trigger-worker.js, password-protected) fetches the newest one and shows it. Nothing
about AI usage goes to the public status page.

The file holds counts and labels only: providers, models, jobs, outcomes, tokens, seconds and what
the provider says is left today. Never a prompt, an answer, error text or a key.

Free-plan limits change without notice, so they are settings, not code: AI_LIMITS (a repository
variable, JSON) overrides DEFAULT_LIMITS, e.g.
    {"groq:qwen/qwen3.8-27b": {"requests_per_day": 1000, "tokens_per_day": 200000}}
Bars turn amber at 70 % and red at 90 % of a limit, like the other free-plan budgets.
The reader's own AI (the page's Explain and Arabic buttons) uses the reader's key and is not here.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

import psycopg
from psycopg.rows import dict_row

from . import db, redact

log = logging.getLogger("threatlens.ai_usage")

FORMAT = 1
DAYS = 7
OUTCOMES = ("ok", "429", "404", "503", "timeout", "error")
BUSY = ("503", "timeout")
WARN_SHARE, BAD_SHARE = 0.7, 0.9
BUSY_WARN, BUSY_BAD = 0.2, 0.5
# Free plans as measured 2026-12-03 (Gemini: AI Studio, project limits; Groq: console limits page).
DEFAULT_LIMITS: dict[str, dict[str, int]] = {
    "gemini": {"requests_per_day": 500},
    "groq": {"requests_per_day": 1000, "tokens_per_day": 200000},
}
SQL = """
SELECT at, provider, model, job, outcome, items, rejected, input_tokens, output_tokens, seconds,
       remaining_requests, remaining_tokens
FROM ai_calls WHERE at > now() - make_interval(days => %(days)s) ORDER BY at
"""


def limits_from_env(env: Mapping[str, str] | None = None) -> dict[str, dict[str, int]]:
    """DEFAULT_LIMITS, updated from AI_LIMITS. Keys are "provider" or "provider:model"; bad
    values are ignored (the defaults stay), so a typo never breaks the hourly run."""
    out = {k: dict(v) for k, v in DEFAULT_LIMITS.items()}
    raw = (env if env is not None else os.environ).get("AI_LIMITS", "").strip()
    if not raw:
        return out
    try:
        given = json.loads(raw)
    except ValueError:
        log.warning("AI_LIMITS is not JSON: ignored")
        return out
    if not isinstance(given, dict):
        return out
    for key, v in given.items():
        if isinstance(key, str) and 0 < len(key) <= 100 and isinstance(v, dict):
            clean = {k: int(n) for k, n in v.items()
                     if k in ("requests_per_day", "tokens_per_day") and isinstance(n, int) and 0 < n < 10**10}
            if clean:
                out[key] = {**out.get(key, {}), **clean}
    return out


def _bucket(outcome: str) -> str:
    return outcome if outcome in OUTCOMES else ("503" if outcome.startswith("5") else "error")


def table(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One line per provider, model and job: calls by outcome, rejected answers, tokens, time."""
    acc: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in rows:
        key = (str(r["provider"]), str(r["model"]), str(r["job"]))
        a = acc.setdefault(key, {"provider": key[0], "model": key[1], "job": key[2], "calls": 0,
                                 **{o: 0 for o in OUTCOMES}, "items": 0, "rejected": 0, "tokens": 0,
                                 "seconds_total": 0.0, "last_ok": None, "remaining_requests": None,
                                 "remaining_tokens": None})
        a["calls"] += 1
        a[_bucket(str(r["outcome"]))] += 1
        a["items"] += int(r.get("items") or 0)
        a["rejected"] += int(r.get("rejected") or 0)
        a["tokens"] += int(r.get("input_tokens") or 0) + int(r.get("output_tokens") or 0)
        a["seconds_total"] += float(r.get("seconds") or 0)
        if r["outcome"] == "ok":
            a["last_ok"] = _iso(r["at"])
        if r.get("remaining_requests") is not None:       # the newest counter the provider sent
            a["remaining_requests"] = int(r["remaining_requests"])
        if r.get("remaining_tokens") is not None:
            a["remaining_tokens"] = int(r["remaining_tokens"])
    out = []
    for a in acc.values():
        a["avg_seconds"] = round(a.pop("seconds_total") / a["calls"], 2)
        out.append(a)
    return sorted(out, key=lambda a: (-a["calls"], a["provider"], a["model"], a["job"]))


def budget(rows: list[Mapping[str, Any]], limits: Mapping[str, Mapping[str, int]]) -> list[dict[str, Any]]:
    """Use in the last 24 hours against each provider's (or model's) daily limit."""
    used: dict[str, dict[str, int]] = defaultdict(lambda: {"requests_per_day": 0, "tokens_per_day": 0})
    for r in rows:
        tokens = int(r.get("input_tokens") or 0) + int(r.get("output_tokens") or 0)
        for key in (str(r["provider"]), f"{r['provider']}:{r['model']}"):
            if key in limits:
                used[key]["requests_per_day"] += 1
                used[key]["tokens_per_day"] += tokens
    out = []
    for key, lim in sorted(limits.items()):
        for kind, limit in sorted(lim.items()):
            n = used[key][kind] if key in used else 0
            share = n / limit
            out.append({"name": f"{key}: {'requests' if kind == 'requests_per_day' else 'tokens'} in 24 h",
                        "used": n, "limit": limit, "share": round(share, 4),
                        "level": "bad" if share >= BAD_SHARE else "warn" if share >= WARN_SHARE else "ok"})
    return out


def checks(day: list[Mapping[str, Any]], week: list[Mapping[str, Any]], bars: list[Mapping[str, Any]],
           now: datetime) -> list[dict[str, str]]:
    out = []
    if not day:
        out.append({"level": "ok", "name": "AI calls", "text": "No AI calls by this copy in the last 24 hours "
                    "(normal when the hourly summaries are off; the weekly email calls on Fridays)."})
    else:
        ok = [r for r in day if r["outcome"] == "ok"]
        busy = sum(r["outcome"] in BUSY or str(r["outcome"]).startswith("5") for r in day) / len(day)
        if not ok:
            out.append({"level": "bad", "name": "AI calls", "text": f"None of the {len(day)} AI calls in the last 24 hours worked."})
        else:
            last = max(r["at"] for r in ok)
            out.append({"level": "ok", "name": "AI calls",
                        "text": f"{len(ok)} of {len(day)} calls worked in the last 24 hours; last one {_ago(last, now)}."})
        level = "bad" if busy >= BUSY_BAD else "warn" if busy >= BUSY_WARN else "ok"
        missing = sum(r["outcome"] == "404" for r in day)
        quota = sum(r["outcome"] == "429" for r in day)
        backup = sum(r["provider"] == "groq" for r in day)
        out.append({"level": "bad" if missing else level, "name": "AI providers",
                    "text": f"Busy or slow: {busy:.0%} of calls; quota reached {quota} time(s); model not found "
                            f"{missing} time(s); Groq used for {backup} call(s)."})
    over = [b for b in bars if b["level"] != "ok"]
    out.append({"level": "bad" if any(b["level"] == "bad" for b in over) else "warn" if over else "ok",
                "name": "AI free plans",
                "text": ("Over 70 %: " + ", ".join(f"{b['name']} {b['share']:.0%}" for b in over)) if over
                else "Every AI budget is under 70 % of its free limit."})
    overview = [r for r in week if r["job"] == "email-overview"]
    gaps = [r for r in week if r["job"] == "email-gapfill"]
    if overview or gaps:
        written = any(r["outcome"] == "ok" and not r.get("rejected") for r in overview)
        out.append({"level": "ok" if written else "warn", "name": "Weekly email AI",
                    "text": f"Week in short: {'written' if written else 'left out (no answer passed the checks)'}; "
                            f"missing summaries filled: {sum(int(r.get('items') or 0) - int(r.get('rejected') or 0) for r in gaps if r['outcome'] == 'ok')}."})
    return out


def summary(rows: list[Mapping[str, Any]], now: datetime, limits: Mapping[str, Mapping[str, int]]) -> dict[str, Any]:
    day = [r for r in rows if r["at"] > now - timedelta(days=1)]
    bars = budget(day, limits)
    return {"format": FORMAT, "generated": _iso(now), "days": DAYS, "today": table(day), "week": table(rows),
            "budget": bars, "checks": checks(day, rows, bars, now)}


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _ago(t: datetime, now: datetime) -> str:
    minutes = int((now - t).total_seconds() // 60)
    return f"{minutes} min ago" if minutes < 120 else f"{minutes // 60} h ago"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.ai_usage", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    redact.install_logging_filter()
    now = datetime.now(timezone.utc)
    try:
        with db.connect() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute(SQL, {"days": DAYS})
                rows = cur.fetchall()
    except psycopg.errors.UndefinedTable:
        rows = []                       # migration 008 not applied yet: an empty report, not a failure
    except (psycopg.Error, OSError) as exc:
        print(f"ai_usage: {redact.redact(str(exc))}", file=sys.stderr)
        return 1
    doc = summary(rows, now, limits_from_env())
    args.out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    print(f"ai_usage: {len(rows)} call(s) in {DAYS} days, {sum(t['calls'] for t in doc['today'])} in 24 h")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
