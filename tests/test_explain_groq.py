"""1.2: the Groq backup model, the shared model errors, the fallback in the explain loop and the
AI usage record. No test calls a real API: the clients run against httpx.MockTransport."""
import json
from datetime import datetime, timezone

import httpx
import pytest

from threatlens import doctor, redact
from threatlens.explain import NOT_DISCLOSED, PARTS, RESPONSE_SCHEMA
from threatlens.explain import __main__ as cli
from threatlens.explain import gemini, groq, llm

GROQ_KEY = "gsk_" + "T3st0nlyNotARealKey0123456789abcd"  # pragma: allowlist secret
CVE = "CVE-2026-12345"
NOW = datetime.now(timezone.utc)


def stored(**over):
    d = {"id": "cve-2026-12345", "type": "vulnerability", "title": "Router flaw",
         "summary": "A buffer overflow in the web interface of ExampleRouter 2.1 lets a remote attacker run code.",
         "identifiers": [CVE], "published_at": NOW, "severity_label": "critical", "severity_score": 9.8,
         "exploited": False, "exploit_probability": 0.2, "products": ["ExampleRouter"], "vendors": ["Example"],
         "platforms": [], "categories": ["Remote code execution"]}
    d.update(over)
    return d


def good():
    return {"what_happened": f"A flaw ({CVE}) in ExampleRouter lets attackers run code.",
            "how_it_works": "Sending too much data to the web page overflows memory.",
            "who_is_affected": "ExampleRouter 2.1 owners.", "what_to_do": NOT_DISCLOSED,
            "categories": ["Remote code execution"]}


def chat(answer=None, finish="stop", content=None):
    return {"model": "qwen/qwen3.8-27b",
            "choices": [{"message": {"content": content if content is not None else json.dumps(answer or good())},
                         "finish_reason": finish}],
            "usage": {"prompt_tokens": 600, "completion_tokens": 400}}


def mock(*responses, seen=None, headers=None):
    queue = list(responses)

    def handler(request):
        if seen is not None:
            seen.append(request)
        r = queue.pop(0)
        if isinstance(r, Exception):
            raise r
        status, payload = r
        return httpx.Response(status, json=payload, headers=headers or {})
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture
def gkey(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", GROQ_KEY)
    monkeypatch.delenv("GROQ_MODEL", raising=False)


# --- Groq client --------------------------------------------------------------------------

def test_groq_is_off_without_a_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert not groq.enabled()
    with pytest.raises(groq.GroqError, match="not set"):
        groq.api_key()


def test_groq_key_only_in_the_authorization_header(gkey):
    seen = []
    ans = groq.generate("sys", "user", RESPONSE_SCHEMA, client=mock((200, chat()), seen=seen))
    req = seen[0]
    assert str(req.url) == groq.API_URL and GROQ_KEY not in str(req.url)
    assert req.headers["authorization"] == f"Bearer {GROQ_KEY}"
    body = json.loads(req.content)
    assert GROQ_KEY not in req.content.decode()
    assert body["model"] == groq.DEFAULT_MODEL and body["max_tokens"] == groq.MAX_OUTPUT_TOKENS <= 1000
    assert body["response_format"] == {"type": "json_object"} and body["reasoning_effort"] == "none"
    assert '"what_happened"' in body["messages"][0]["content"]        # the schema rides in the instructions
    assert ans.provider == "groq" and ans.input_tokens == 600 and ans.output_tokens == 400


def test_groq_model_override_and_no_reasoning_flag_for_other_models(gkey, monkeypatch):
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    seen = []
    groq.generate("s", "u", {}, client=mock((200, chat()), seen=seen))
    body = json.loads(seen[0].content)
    assert body["model"] == "openai/gpt-oss-120b" and "reasoning_effort" not in body


def test_groq_reads_what_is_left_today(gkey):
    h = {"x-ratelimit-remaining-requests": "987", "x-ratelimit-remaining-tokens": "7400"}
    ans = groq.generate("s", "u", {}, client=mock((200, chat()), headers=h))
    assert (ans.remaining_requests, ans.remaining_tokens) == (987, 7400)
    ans = groq.generate("s", "u", {}, client=mock((200, chat()), headers={"x-ratelimit-remaining-requests": "x"}))
    assert ans.remaining_requests is None


def test_groq_strips_hidden_thinking(gkey):
    ans = groq.generate("s", "u", {}, client=mock((200, chat(content="<think>hmm</think>\n{\"a\": 1}"))))
    assert ans.text == '{"a": 1}'


@pytest.mark.parametrize("status,exc", [(429, groq.QuotaReached), (404, groq.ModelMissing)])
def test_groq_quota_and_missing_model_stop_at_once(gkey, status, exc):
    with pytest.raises(exc) as e:
        groq.generate("s", "u", {}, client=mock((status, {"error": {"message": GROQ_KEY}})), sleep=lambda s: None)
    assert isinstance(e.value, llm.ModelError) and GROQ_KEY not in str(e.value)


def test_groq_server_error_is_retried(gkey):
    ans = groq.generate("s", "u", {}, client=mock((503, {}), (200, chat())), sleep=lambda s: None)
    assert ans.provider == "groq"
    with pytest.raises(groq.GroqError, match="HTTP 503"):
        groq.generate("s", "u", {}, client=mock((503, {}), (503, {}), (503, {})), sleep=lambda s: None)


def test_groq_network_error_message_has_no_key(gkey):
    err = httpx.ConnectError(f"boom {GROQ_KEY}")
    with pytest.raises(groq.GroqError) as e:
        groq.generate("s", "u", {}, client=mock(err, err, err), sleep=lambda s: None)
    assert GROQ_KEY not in str(e.value) and "ConnectError" in str(e.value)


@pytest.mark.parametrize("payload,reason", [
    ([], "not a JSON object"),
    ({"choices": []}, "no choice"),
    (chat(finish="length"), "not finished"),
    (chat(content="  "), "empty"),
])
def test_groq_unusable_answers(gkey, payload, reason):
    with pytest.raises(groq.GroqError, match=reason):
        groq.generate("s", "u", {}, client=mock((200, payload)))


def test_groq_oversized_and_non_json(gkey):
    big = chat(content="x" * (groq.MAX_ANSWER_BYTES + 10))
    with pytest.raises(groq.GroqError, match="larger"):
        groq.generate("s", "u", {}, client=mock((200, big)))
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=b"<html>")))
    with pytest.raises(groq.GroqError, match="not JSON"):
        groq.generate("s", "u", {}, client=c)


def test_gemini_404_is_a_missing_model_not_busy(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-gemini-key-123456")  # pragma: allowlist secret
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404, json={})))
    with pytest.raises(gemini.ModelMissing, match="404"):
        gemini.generate("s", "u", {}, client=c, model="gemini-2.5-flash")
    assert issubclass(gemini.ModelMissing, llm.ModelMissing) and issubclass(gemini.QuotaReached, llm.QuotaReached)


def test_redact_masks_groq_keys(gkey):
    assert GROQ_KEY not in redact.redact(f"key={GROQ_KEY} and {GROQ_KEY}")
    assert "gsk_" not in redact.redact("Bearer gsk_abcdefghijklmnopqrstuvwxyz0123")


def test_doctor_lists_groq_as_optional():
    assert "GROQ_API_KEY" in doctor.OPTIONAL and "GROQ_MODEL" in doctor.OPTIONAL


# --- explain loop: fallback and usage -----------------------------------------------------

def provider(name, *outcomes, batch=1, gap=0.0, seen=None):
    queue = list(outcomes)

    def call(system, user, schema):
        if seen is not None:
            seen.append(name)
        o = queue.pop(0)
        if isinstance(o, Exception):
            raise o
        return llm.Answer(text=o, model=f"{name}-model", input_tokens=10, output_tokens=5, provider=name,
                          remaining_requests=99 if name == "groq" else None)
    return cli.Provider(name, f"{name}-model", call, batch, gap)


ITEMS = [stored(id=f"i{n}") for n in range(4)]
OK = json.dumps(good())


@pytest.mark.parametrize("failure", [gemini.QuotaReached("HTTP 429"), gemini.ModelMissing("HTTP 404")])
def test_quota_or_missing_model_moves_the_rest_to_the_backup(failure):
    seen, usage = [], []
    provs = [provider("gemini", failure, seen=seen), provider("groq", OK, OK, OK, OK, seen=seen)]
    done, counts = cli.explain_items(ITEMS, providers=provs, usage=usage)
    assert [d["item_id"] for d in done] == ["i0", "i1", "i2", "i3"]
    assert seen == ["gemini", "groq", "groq", "groq", "groq"] and counts["fallback"] == 1
    assert [u["outcome"] for u in usage] == [failure.args[0][5:8], "ok", "ok", "ok", "ok"]
    assert usage[1]["provider"] == "groq" and usage[1]["remaining_requests"] == 99
    assert {d["model"] for d in done} == {"groq-model"}


def test_busy_model_moves_to_the_backup_after_two_failures():
    busy = gemini.GeminiError("HTTP 503 from model x")
    usage = []
    provs = [provider("gemini", busy, busy), provider("groq", OK, OK)]
    done, counts = cli.explain_items(ITEMS, providers=provs, usage=usage)
    # the two items of the failed calls wait for the next run; the rest go to Groq
    assert [d["item_id"] for d in done] == ["i2", "i3"]
    assert counts["failed"] == 2 and counts["fallback"] == 1 and counts["ok"] == 2
    assert [u["outcome"] for u in usage] == ["503", "503", "ok", "ok"]


def test_without_a_backup_the_old_busy_stop_is_kept():
    busy = gemini.GeminiError("ReadTimeout after 3 attempt(s)")
    usage = []
    done, counts = cli.explain_items(ITEMS, providers=[provider("gemini", busy, busy)], usage=usage)
    assert done == [] and counts == {"failed": 2, "busy_stop": 1}
    assert [u["outcome"] for u in usage] == ["timeout", "timeout"]


def test_backup_quota_ends_the_run():
    provs = [provider("gemini", gemini.QuotaReached("HTTP 429")), provider("groq", OK, groq.QuotaReached("HTTP 429"))]
    done, counts = cli.explain_items(ITEMS, providers=provs)
    assert [d["item_id"] for d in done] == ["i0"] and counts["quota_reached"] == 2


def test_backup_waits_between_calls_and_respects_the_budget(monkeypatch):
    waits = []
    provs = [provider("groq", OK, OK, OK, OK, gap=30.0)]
    done, _ = cli.explain_items(ITEMS[:2], providers=provs, sleep=waits.append)
    assert len(done) == 2 and len(waits) == 1 and 29 < waits[0] <= 30
    # a wait that would pass the time budget is not started
    waits.clear()
    done, counts = cli.explain_items(ITEMS[:2], providers=[provider("groq", OK, OK, gap=30.0)],
                                     sleep=waits.append, budget=10)
    assert len(done) == 1 and waits == [] and counts["time_stop"] == 1


def test_rejected_answers_are_counted_in_the_usage_record():
    usage = []
    done, counts = cli.explain_items(ITEMS[:1], providers=[provider("groq", '{"nope": 1}')], usage=usage)
    assert done == [] and counts["rejected"] == 1
    assert usage[0]["outcome"] == "ok" and usage[0]["rejected"] == 1 and usage[0]["items"] == 1


def test_usage_record_holds_no_text():
    usage = []
    cli.explain_items(ITEMS[:1], providers=[provider("groq", OK)], usage=usage)
    assert set(usage[0]) == {"provider", "model", "job", "outcome", "items", "rejected", "input_tokens",
                             "output_tokens", "seconds", "remaining_requests", "remaining_tokens"}
    assert all(not isinstance(v, str) or len(v) < 40 for v in usage[0].values())


def test_default_providers_follow_the_keys(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert cli.default_providers(5) == []
    monkeypatch.setenv("GEMINI_API_KEY", "test-only-gemini-key-123456")  # pragma: allowlist secret
    assert [p.name for p in cli.default_providers(5)] == ["gemini"]
    monkeypatch.setenv("GROQ_API_KEY", GROQ_KEY)
    ps = cli.default_providers(5)
    assert [(p.name, p.batch, p.gap) for p in ps] == [("gemini", 5, 0.0), ("groq", 1, groq.MIN_GAP)]
    monkeypatch.delenv("GEMINI_API_KEY")
    assert [p.name for p in cli.default_providers(5)] == ["groq"]


@pytest.mark.parametrize("exc,label", [
    (gemini.QuotaReached("x"), "429"), (groq.ModelMissing("x"), "404"),
    (gemini.GeminiError("HTTP 503 from model m"), "503"), (groq.GroqError("ReadTimeout after 3 attempt(s)"), "timeout"),
    (groq.GroqError("empty answer"), "error"),
])
def test_outcome_labels(exc, label):
    assert cli.outcome_of(exc) == label


def test_store_usage_writes_rows_and_drops_old_ones(conn):
    conn.execute("INSERT INTO ai_calls (at, provider, model, job, outcome) VALUES (now() - interval '61 days', 'g', 'm', 'explain', 'ok')")
    conn.commit()
    row = {"provider": "groq", "model": "qwen/qwen3.8-27b", "job": "explain", "outcome": "ok", "items": 1,
           "rejected": 0, "input_tokens": 600, "output_tokens": 400, "seconds": 0.5,
           "remaining_requests": 987, "remaining_tokens": 7400}
    cli.store_usage(conn, [row, {**row, "outcome": "429", "input_tokens": None, "output_tokens": None}])
    rows = conn.execute("SELECT provider, outcome, remaining_requests FROM ai_calls ORDER BY id").fetchall()
    assert [tuple(r.values()) for r in rows] == [("groq", "ok", 987), ("groq", "429", 987)]
    cli.store_usage(conn, [])          # nothing to write: no error, nothing changes
    assert conn.execute("SELECT count(*) AS n FROM ai_calls").fetchone()["n"] == 2


def test_parts_unchanged():
    assert PARTS == ("what_happened", "how_it_works", "who_is_affected", "what_to_do")
