"""1.2: the AI usage file for the admin page."""
import json
from datetime import datetime, timedelta, timezone

import psycopg

from threatlens import ai_usage

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def row(minutes_ago=10, provider="gemini", model="gemini-flash-lite-latest", job="explain", outcome="ok", items=5,
        rejected=0, tin=1000, tout=500, seconds=1.5, rr=None, rt=None):
    return {"at": NOW - timedelta(minutes=minutes_ago), "provider": provider, "model": model, "job": job,
            "outcome": outcome, "items": items, "rejected": rejected, "input_tokens": tin, "output_tokens": tout,
            "seconds": seconds, "remaining_requests": rr, "remaining_tokens": rt}


def test_table_groups_by_provider_model_and_job():
    rows = [row(), row(outcome="503", tin=None, tout=None), row(provider="groq", model="qwen/qwen3.8-27b", items=1,
            rr=998, rt=6400), row(provider="groq", model="qwen/qwen3.8-27b", items=1, rejected=1, rr=997, rt=6100),
            row(outcome="weird")]
    t = ai_usage.table(rows)
    g = next(x for x in t if x["provider"] == "gemini")
    assert (g["calls"], g["ok"], g["503"], g["error"]) == (3, 1, 1, 1)
    assert g["tokens"] == 3000 and g["avg_seconds"] == 1.5 and g["last_ok"].endswith("Z")
    q = next(x for x in t if x["provider"] == "groq")
    assert (q["calls"], q["rejected"], q["remaining_requests"], q["remaining_tokens"]) == (2, 1, 997, 6100)


def test_budget_against_daily_limits_with_levels():
    rows = [row(provider="groq", model="qwen/qwen3.8-27b", tin=80000, tout=70000)]
    bars = {b["name"]: b for b in ai_usage.budget(rows, ai_usage.DEFAULT_LIMITS)}
    tok = bars["groq: tokens in 24 h"]
    assert tok["used"] == 150000 and tok["share"] == 0.75 and tok["level"] == "warn"
    assert bars["groq: requests in 24 h"]["level"] == "ok"
    assert bars["gemini: requests in 24 h"]["used"] == 0
    bars = ai_usage.budget([row()] * 460, ai_usage.DEFAULT_LIMITS)
    assert next(b for b in bars if b["name"] == "gemini: requests in 24 h")["level"] == "bad"


def test_limits_can_be_changed_without_code_and_typos_are_ignored():
    env = {"AI_LIMITS": json.dumps({"groq:qwen/qwen3.8-27b": {"requests_per_day": 900, "tokens_per_day": "x"},
                                    "gemini": {"requests_per_day": 20}, "bad": 5})}
    lim = ai_usage.limits_from_env(env)
    assert lim["gemini"] == {"requests_per_day": 20} and lim["groq:qwen/qwen3.8-27b"] == {"requests_per_day": 900}
    assert lim["groq"] == ai_usage.DEFAULT_LIMITS["groq"]
    assert ai_usage.limits_from_env({"AI_LIMITS": "{not json"}) == ai_usage.DEFAULT_LIMITS
    assert ai_usage.limits_from_env({}) == ai_usage.DEFAULT_LIMITS


def levels(doc):
    return {c["name"]: c["level"] for c in doc["checks"]}


def test_quiet_day_is_fine():
    doc = ai_usage.summary([], NOW, ai_usage.DEFAULT_LIMITS)
    assert levels(doc) == {"AI calls": "ok", "AI free plans": "ok"} and doc["today"] == [] and doc["format"] == 1


def test_checks_busy_missing_and_nothing_working():
    busy = [row(outcome="503")] * 3 + [row()]
    assert levels(ai_usage.summary(busy, NOW, ai_usage.DEFAULT_LIMITS))["AI providers"] == "bad"
    missing = [row(), row(outcome="404")]
    assert levels(ai_usage.summary(missing, NOW, ai_usage.DEFAULT_LIMITS))["AI providers"] == "bad"
    none_ok = [row(outcome="429"), row(outcome="timeout")]
    assert levels(ai_usage.summary(none_ok, NOW, ai_usage.DEFAULT_LIMITS))["AI calls"] == "bad"
    fine = ai_usage.summary([row(), row(provider="groq", model="m")], NOW, ai_usage.DEFAULT_LIMITS)
    text = {c["name"]: c["text"] for c in fine["checks"]}
    assert "2 of 2 calls worked" in text["AI calls"] and "Groq used for 1 call" in text["AI providers"]


def test_weekly_email_check_and_old_rows_stay_out_of_today():
    rows = [row(minutes_ago=3 * 24 * 60, job="email-overview", items=1),
            row(minutes_ago=3 * 24 * 60, job="email-gapfill", items=3, rejected=1)]
    doc = ai_usage.summary(rows, NOW, ai_usage.DEFAULT_LIMITS)
    assert doc["today"] == [] and len(doc["week"]) == 2
    c = next(c for c in doc["checks"] if c["name"] == "Weekly email AI")
    assert c["level"] == "ok" and "written" in c["text"] and "filled: 2" in c["text"]
    rejected = ai_usage.summary([row(minutes_ago=60, job="email-overview", items=1, rejected=1)], NOW,
                                ai_usage.DEFAULT_LIMITS)
    assert next(c for c in rejected["checks"] if c["name"] == "Weekly email AI")["level"] == "warn"


def test_file_holds_counts_and_labels_only():
    doc = ai_usage.summary([row(), row(provider="groq", model="qwen/qwen3.8-27b", rr=1, rt=2)], NOW,
                           ai_usage.DEFAULT_LIMITS)
    keys = {k for t in doc["today"] for k in t}
    assert keys == {"provider", "model", "job", "calls", "ok", "429", "404", "503", "timeout", "error", "items",
                    "rejected", "tokens", "avg_seconds", "last_ok", "remaining_requests", "remaining_tokens"}
    json.dumps(doc)                                       # plain JSON


def test_main_reads_the_table_with_the_given_login(conn, dsn, tmp_path, monkeypatch, capsys):
    conn.execute("INSERT INTO ai_calls (provider, model, job, outcome, input_tokens, output_tokens) "
                 "VALUES ('groq', 'qwen/qwen3.8-27b', 'explain', 'ok', 10, 5)")
    conn.commit()
    monkeypatch.setattr(ai_usage.db, "connect", lambda: psycopg.connect(dsn))
    out = tmp_path / "ai.json"
    assert ai_usage.main(["--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["today"][0]["provider"] == "groq" and "1 call(s) in 7 days" in capsys.readouterr().out


def test_main_before_the_migration_writes_an_empty_report(tmp_path, monkeypatch):
    class Missing:
        def __enter__(self):
            raise psycopg.errors.UndefinedTable("relation ai_calls does not exist")

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(ai_usage.db, "connect", lambda: Missing())
    out = tmp_path / "ai.json"
    assert ai_usage.main(["--out", str(out)]) == 0 and json.loads(out.read_text())["today"] == []


def test_main_database_error_is_reported_without_secrets(tmp_path, monkeypatch, capsys):
    def broken():
        raise psycopg.OperationalError("password=hunter2-secret failed")  # pragma: allowlist secret
    monkeypatch.setattr(ai_usage.db, "connect", broken)
    assert ai_usage.main(["--out", str(tmp_path / "ai.json")]) == 1
    assert "hunter2-secret" not in capsys.readouterr().err
