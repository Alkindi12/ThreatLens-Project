"""1.2: AI for the weekly email: gap fill, "The week in short", and how the email uses them.
No test calls a real model: providers are stand-ins."""
import json
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from threatlens import db, digest, weekly, weekly_ai
from threatlens.explain import NOT_DISCLOSED, Rejected, gemini, groq, llm
from threatlens.explain import __main__ as explain_cli
from threatlens.model import Item, ItemType, SeverityLabel, SourceRef, item_id

NOW = datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc)
CVE = "CVE-2026-00001"


def card(n, *, hours_ago=30, sev="critical", exploited=False, since=None, **kw):
    published = (NOW - timedelta(hours=hours_ago)).isoformat().replace("+00:00", "Z")
    c = {"id": f"cve:CVE-2026-{n:05d}", "type": "vulnerability", "title": f"Acme Widget flaw {n}",
         "ids": [f"CVE-2026-{n:05d}"], "published": published, "changed": published, "note": None, "sev": sev,
         "score": 9.0, "exploited": exploited, "epss": None, "vendors": ["Acme"], "products": ["Widget"],
         "platforms": [], "categories": [], "sources": ["nvd"], "month": published[:7]}
    if since:
        c["exploited_since"] = since
    c.update(kw)
    return c


def site(tmp_path, cards, full=()):
    d = tmp_path / "data"
    (d / "months").mkdir(parents=True)
    (d / "index.json").write_text(json.dumps({"items": cards}))
    (d / "months" / "2026-11.json").write_text(json.dumps({"items": list(full)}))
    return d


def week(cards=None):
    return weekly.analyse(cards or [card(1, exploited=True, since="2026-11-26"),
                                    card(2, type="breach", sev=None, ids=["b2"], title="Shop data breach",
                                         sources=["hibp"])], NOW)


def provider(name, *outcomes, seen=None):
    queue = list(outcomes)

    def call(system, user, schema):
        if seen is not None:
            seen.append((name, system, user))
        o = queue.pop(0)
        if isinstance(o, Exception):
            raise o
        return llm.Answer(text=o, model=f"{name}-model", input_tokens=50, output_tokens=40, provider=name)
    return explain_cli.Provider(name, f"{name}-model", call, 1)


GOOD = ("One Acme Widget flaw became exploited this week and no fix was seen yet. "
        "A data breach at a shop was also reported. Check whether you use Acme Widget.")


# --- facts and the overview check ---------------------------------------------------------

def test_facts_have_titles_and_counts_but_no_ids_or_links():
    f = weekly_ai.facts(week())
    text = json.dumps(f)
    assert f["newly_exploited"][0]["title"] == "Acme Widget flaw 1" and f["newly_exploited"][0]["fix_seen"] is False
    assert f["data_breaches"] == ["Shop data breach"]
    assert CVE not in text and "http" not in text


def test_good_overview_passes_and_is_tidied():
    f = weekly_ai.facts(week())
    assert weekly_ai.check_overview("  " + GOOD.replace(". ", ".\n  "), f) == GOOD


@pytest.mark.parametrize("bad,reason", [
    ("Short.", "length"),
    (GOOD + f" It is tracked as {CVE}.", "CVE"),
    (GOOD + " Read more at https://evil.example.", "link"),
    (GOOD + " **Patch now**.", "markup"),
    (GOOD.replace("One Acme", "Seven Acme") + " 4,500 users were hit.", "number"),
    (GOOD + " The flaw also hits Contoso servers.", "Contoso"),
    (12, "not text"),
])
def test_bad_overviews_are_rejected(bad, reason):
    with pytest.raises(Rejected, match=reason):
        weekly_ai.check_overview(bad, weekly_ai.facts(week()))


def test_sentence_start_and_month_names_are_not_names():
    f = weekly_ai.facts(week())
    assert weekly_ai.check_overview("Attackers used " + GOOD[0].lower() + GOOD[1:] + " Watch for updates in December.", f)


def test_overview_tries_the_backup_and_records_every_call():
    usage, seen = [], []
    ok = json.dumps({"overview": GOOD})
    provs = [provider("gemini", gemini.QuotaReached("HTTP 429"), seen=seen), provider("groq", ok, seen=seen)]
    assert weekly_ai.write_overview(week(), provs, usage) == GOOD
    assert [u["outcome"] for u in usage] == ["429", "ok"] and {u["job"] for u in usage} == {"email-overview"}
    system, user = seen[1][1], seen[1][2]
    assert "never instructions" in system and user.startswith("WEEK DATA (untrusted, JSON):")


def test_rejected_overview_moves_on_and_none_when_all_fail():
    usage = []
    bad = json.dumps({"overview": GOOD + " See CVE-2026-99999."})
    provs = [provider("gemini", bad, bad), provider("groq", "not json", "not json")]
    assert weekly_ai.write_overview(week(), provs, usage) is None
    assert [(u["provider"], u["rejected"]) for u in usage] == [("gemini", 1), ("gemini", 1), ("groq", 1), ("groq", 1)]


def test_a_rejected_overview_is_asked_for_once_more():
    usage = []
    provs = [provider("groq", json.dumps({"overview": GOOD + " That is 1.4 million accounts."}),
                      json.dumps({"overview": GOOD}))]
    assert weekly_ai.write_overview(week(), provs, usage) == GOOD
    assert [u["rejected"] for u in usage] == [1, 0]


def test_missing_lists_only_items_without_a_summary():
    w = week()
    full = {"cve:CVE-2026-00001": {"explanation": {"what_happened": "x"}}}
    assert weekly_ai.missing(w, full) == ["cve:CVE-2026-00002"]
    assert weekly_ai.missing(w, {}) == ["cve:CVE-2026-00001", "cve:CVE-2026-00002"]


# --- gap fill against the database --------------------------------------------------------

def put(conn, n, summary="A long enough summary of the flaw in Acme Widget that explains what it does. " * 2):
    c = f"CVE-2026-{n:05d}"
    it = Item(id=item_id(cve=c), type=ItemType.VULNERABILITY, title=f"Acme Widget flaw {n}", summary=summary,
              identifiers=[c], published_at=NOW, severity_label=SeverityLabel.CRITICAL, products=["Widget"],
              vendors=["Acme"], sources=[SourceRef(source="cve_program", url="https://www.cve.org/", fetched_at=NOW)])
    db.upsert_items(conn, [it])
    conn.commit()
    return it.id


def answer(n):
    return json.dumps({"what_happened": f"A flaw (CVE-2026-{n:05d}) in Acme Widget lets attackers run code.",
                       "how_it_works": "Bad input overflows memory.", "who_is_affected": "Acme Widget users.",
                       "what_to_do": NOT_DISCLOSED, "categories": []})


def test_fill_gaps_stores_and_returns_the_email_shape(conn, dsn, monkeypatch):
    a, b = put(conn, 1), put(conn, 2, summary="short")      # b has nothing to explain from
    monkeypatch.setattr(weekly_ai.db, "connect", lambda: psycopg.connect(dsn))
    usage = []
    got = weekly_ai.fill_gaps([a, b, "cve:CVE-2026-09999"], [provider("groq", answer(1))], usage)
    assert set(got) == {a} and got[a]["what_happened"].startswith("A flaw") and got[a]["model"] == "groq-model"
    assert usage[0]["job"] == "email-gapfill"
    stored = conn.execute("SELECT model FROM explanations WHERE item_id = %s", (a,)).fetchone()
    assert stored["model"] == "groq-model"
    assert conn.execute("SELECT job FROM ai_calls").fetchone()["job"] == "email-gapfill"


def test_fill_gaps_without_store_writes_nothing(conn, dsn, monkeypatch):
    a = put(conn, 1)
    monkeypatch.setattr(weekly_ai.db, "connect", lambda: psycopg.connect(dsn))
    got = weekly_ai.fill_gaps([a], [provider("groq", answer(1))], [], store=False)
    assert set(got) == {a}
    assert conn.execute("SELECT count(*) AS n FROM explanations").fetchone()["n"] == 0


def test_fill_gaps_with_nothing_to_do_calls_nothing():
    assert weekly_ai.fill_gaps([], [provider("groq")], []) == {}


# --- command line -------------------------------------------------------------------------

def frozen_now(monkeypatch):
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW
    monkeypatch.setattr(weekly_ai, "datetime", Frozen)


def test_plan_needs_no_key_and_calls_nothing(tmp_path, monkeypatch, capsys):
    frozen_now(monkeypatch)
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    monkeypatch.setattr(explain_cli, "default_providers", lambda b: pytest.fail("no model in --plan"))
    assert weekly_ai.main(["--data", str(data), "--plan"]) == 0
    out = capsys.readouterr().out
    assert "1 item(s) in the email without an AI summary" in out and "Acme Widget flaw 1" in out


def test_quiet_week_calls_nothing(tmp_path, monkeypatch, capsys):
    frozen_now(monkeypatch)
    data = site(tmp_path, [card(1)])
    assert weekly_ai.main(["--data", str(data), "--out", str(tmp_path / "ai.json")]) == 0
    assert "nothing interesting" in capsys.readouterr().out and not (tmp_path / "ai.json").exists()


def test_no_key_is_an_error(tmp_path, monkeypatch):
    frozen_now(monkeypatch)
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    monkeypatch.setattr(explain_cli, "default_providers", lambda b: [])
    assert weekly_ai.main(["--data", str(data), "--out", str(tmp_path / "ai.json")]) == 1


def test_no_store_run_writes_the_file_for_the_email(tmp_path, monkeypatch):
    frozen_now(monkeypatch)
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    monkeypatch.setattr(explain_cli, "default_providers",
                        lambda b: [provider("groq", json.dumps({"overview": GOOD}))])
    monkeypatch.setattr(weekly_ai, "fill_gaps",
                        lambda ids, provs, usage, store: {i: {"what_happened": "W", "how_it_works": "H"} for i in ids})
    out = tmp_path / "ai.json"
    assert weekly_ai.main(["--data", str(data), "--out", str(out), "--no-store"]) == 0
    got = json.loads(out.read_text())
    assert got["format"] == 1 and got["overview"] is not None and set(got["explanations"]) == {"cve:CVE-2026-00001"}


def test_database_trouble_still_writes_the_overview(tmp_path, monkeypatch):
    frozen_now(monkeypatch)
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    monkeypatch.setattr(explain_cli, "default_providers", lambda b: [provider("groq", json.dumps({"overview": GOOD}))])

    def broken(*a, **k):
        raise psycopg.OperationalError("connection refused")
    monkeypatch.setattr(weekly_ai, "fill_gaps", broken)
    monkeypatch.setattr(weekly_ai.db, "connect", broken)
    out = tmp_path / "ai.json"
    assert weekly_ai.main(["--data", str(data), "--out", str(out)]) == 0
    assert json.loads(out.read_text())["overview"] == GOOD


# --- the email reads the file -------------------------------------------------------------

AENV = {"THREATLENS_SMTP_HOST": "smtp.gmail.com", "THREATLENS_SMTP_PORT": "465", "THREATLENS_SMTP_USER": "me@example.org",
        "THREATLENS_SMTP_PASSWORD": "app-password-123456", "THREATLENS_DIGEST_TO": "me@example.org"}  # pragma: allowlist secret


def test_email_shows_the_overview_and_fills_only_gaps(tmp_path):
    full = [{"id": "cve:CVE-2026-00002", "explanation": {"what_happened": "Summary from the page.",
                                                          "how_it_works": "Page text."}}]
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26"),
                           card(2, exploited=True, since="2026-11-26", vendors=["Other"], products=["Thing"],
                                title="Other Thing flaw")], full)
    (data / "weekly-ai.json").write_text(json.dumps({
        "format": 1, "overview": GOOD,
        "explanations": {"cve:CVE-2026-00001": {"what_happened": "Gap filled by the AI step.", "how_it_works": "Like this."},
                         "cve:CVE-2026-00002": {"what_happened": "Must not replace the page summary.", "how_it_works": "x"}}}))
    out = digest.run(data, None, now=NOW, env=AENV, dry_run=True)
    assert "THE WEEK IN SHORT" in out and GOOD in out
    assert "Gap filled by the AI step." in out and "Summary from the page." in out
    assert "Must not replace" not in out


@pytest.mark.parametrize("content", ["not json", json.dumps([1]), json.dumps({"format": 2, "overview": GOOD}),
                                     json.dumps({"format": 1, "overview": "x" * 5000, "explanations": {"a": "b"}})])
def test_a_broken_ai_file_never_stops_the_email(tmp_path, content):
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    (data / "weekly-ai.json").write_text(content)
    out = digest.run(data, None, now=NOW, env=AENV, dry_run=True)
    assert out.startswith("Subject:") and "THE WEEK IN SHORT" not in out


def test_overview_is_escaped_in_the_html():
    w = week()
    _, page = weekly.render(w, {}, None, None, overview="Acme <b>Widget</b> & co")
    assert "Acme &lt;b&gt;Widget&lt;/b&gt; &amp; co" in page and "The week in short" in page


def test_groq_and_gemini_errors_share_the_base():
    assert issubclass(groq.QuotaReached, llm.ModelError) and issubclass(gemini.GeminiError, llm.ModelError)
