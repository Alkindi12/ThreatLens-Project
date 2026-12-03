# Stage 4: AI explanations

Every item gets a plain-language explanation in four parts (what happened, how it works, who is
affected, what to do), labelled "AI-generated summary" (proposal 7.2). Arabic is built in but
**off** (`EXPLAIN_ARABIC=1` turns it on): design decision 2026-11-26 after the free small model
made about one Arabic spelling error per item and the larger Flash models only answered 503.

## Samples (2026-11-26)

| Run | Model | Result |
| --- | --- | --- |
| 45794770600 | gemini-3.5-flash-lite (prompt v1) | 2 ok, 1 rejected (Arabic left in English), 2 × 503. Fix facts missing, old KEV queue. |
| 45795699797 | gemini-3.5-flash-lite (v2) | 4 ok, 1 × 503. English good; Arabic about one error per item. |
| 45795921432 | gemini-3.5-flash (v2) | 5 × 503; found the open-transaction bug (fixed in #93). |
| 45796981090 | gemini-flash-latest (v2) | 5 × 503. |

## Model

- **Gemini API, free tier** (design decision 2026-11-26). GitHub Models was the first choice but
  was retired on 2026-07-30.
- Key: GitHub secret `GEMINI_API_KEY`, from AI Studio, Google project `tour` with **billing
  disabled**. With no billing account the worst case is a quota error, never a bill.
- Model: `GEMINI_MODEL`, default `gemini-flash-lite-latest` (Google's moving alias).
  `python -m threatlens.explain --list-models` shows what the key can call.
- Free-tier limits are not published in advance; they show in AI Studio → Rate limit (see Queue
  for the numbers sized against). HTTP 429 stops the batch for that run; the queue continues on
  the next run.

## Backup model: Groq (1.2)

- Optional. With secret `GROQ_API_KEY` (each copy's owner makes a free key at console.groq.com;
  keys are never shared), the run moves to Groq when Gemini reaches its quota (429), is not
  available (404) or fails two calls in a row (busy). Without the key nothing changes.
- Model: `GROQ_MODEL`, default `qwen/qwen3.8-27b`. Free plan measured 2026-12-03: 30 requests and
  8K tokens a minute, 1,000 requests and 200K tokens a day, and 1,000 output tokens a minute
  (not on the limits page). So Groq gets one item per call, answers stop at 900 tokens, and the
  loop waits 30 seconds between Groq calls (about 4-5 items in the 150-second budget).
- A 404 now means "model not available" and moves on at once. Before 1.2 it counted as busy.

## Usage record (1.2)

Every model call adds one row to `ai_calls` (migration 008): provider, model, job, outcome (`ok`,
`429`, `404`, `503`, `timeout`, `error`), items, rejected answers, tokens, seconds, and what Groq
says is left today. No prompt, answer or error text, never a key. Rows are kept 60 days. The
admin page shows them; nothing about AI usage is on the public status page.

## Safety

| Risk | Control |
| --- | --- |
| Prompt injection in advisory text | Source text is sent as a JSON string inside a marked data block; the instructions say it is data. Answers are checked in code, not trusted. |
| Invented facts | "Only from the advisory", `Not yet disclosed.` when unknown; any CVE ID in the answer must be one of the item's own identifiers. G4 hand-checks 50. |
| Malicious links or markup | Answers with a URL, HTML, markdown or code are rejected. The page shows the item's stored source links, never model text as HTML. |
| Attack instructions | Defensive-only rule in the prompt; code and commands rejected by the checker. |
| Key leak | Gemini key only in the `x-goog-api-key` header, Groq key only in `Authorization` (never in a URL); `redact` masks both (and any `gsk_…` key) in every log and error. |

## Storage

Table `explanations` (migration 007), one row per item, `ON DELETE CASCADE` so retention removes
it with its item. `source_hash` records what the model saw. The migration grants the collector
(write) and reader (read, needed by the nightly `pg_dump`) logins itself, because the hourly
run applies migrations on its own.

## Queue

Items with a summary of 80+ characters and no explanation, published in the last 14 days or
exploited, rejected CVEs left out. Order: exploited, then **news and breaches**, then critical,
exploit chance, score, newest. (Until 2026-12-01 news and breaches came last because they have no
score, so they never got a summary.)

Each run explains at most `--limit` items (default 25), `--batch` items per model call
(default 5). The free tier counts **calls**, not items: Gemini 3.5 Flash Lite allows 15 calls a
minute and 500 a day (AI Studio → Rate limit, 2026-12-01). At two runs an hour that is about
5 × 48 = 240 calls and up to 1,200 items a day, close to everything new (about 580 items a day),
with half the daily quota left for errors and the maintenance tasks. Before this change it was
1 item per call and 5 per run: about 240 items a day, so most medium and high items, and every
news story and breach, had no summary.

Batching keeps the single-item rules word for word; only the framing says "several advisories,
each with a ref, never carry a fact from one into another". Each item's answer is still checked
on its own (its CVE IDs must be its own), and an item missing from the answer, answered twice or
rejected waits for the next run. `--batch 1` is the exact single-item prompt of G4. Each stored
explanation records an equal share of its call's tokens. Neon data out grows by about 2-3 KB per
explanation (about 3 MB a day at full use).

## Reader side (step 4.4)

Items outside the hourly queue, and the question box, use the **reader's own model**, set in
"AI assistant" on the feed page (`threatlens/web/assist.js`):

Items without a summary say why and show a **Set up AI assistant** button that opens these
settings with Gemini picked and the cursor in the key box.

| Choice | Where requests go | Notes |
| --- | --- | --- |
| Off (default) | nowhere | Hourly summaries still show. |
| Gemini, own key | `generativelanguage.googleapis.com`, key in the `x-goog-api-key` header | Key kept for this tab only, unless "Remember on this device" (then `localStorage`). "Forget key" removes it. |
| Groq, own free key (1.2) | `api.groq.com`, key in the `Authorization` header | Same key rules; each provider has its own key slot. Default model `qwen/qwen3.8-27b`, answers capped at 900 tokens (the free plan's output limit). |
| Local model (Ollama) | `http://127.0.0.1:11434` or `http://localhost:11434` only | No key. Ollama must allow the page: `OLLAMA_ORIGINS=<page address> ollama serve`. |

- The page's CSP `connect-src` allows exactly those four origins besides itself.
- Keys are never shared: each reader uses their own key, and it goes only to the provider they chose.

### Arabic on request (1.2)

Every summary (from the site or from the reader's model) has an **العربية** button; items without
a summary also get **اشرح بالعربية** (explain, then translate). Nothing is translated automatically.

1. The reader's model translates the four English parts with a fixed term list (terms only: example
   sentences made a model flip meanings in the 2026-12-03 tests).
2. Word checks in the browser: Arabic script, known wrong terms and slips (هذا الثغرة، يُتأثر، التنازلات،
   "تتأثر الثغرة ب" ...), the standard term for XSS, mitigations, SQL injection and remote code
   execution, and every version number and CVE ID kept. "Not yet disclosed." and CISA's action
   sentence get fixed, person-checked Arabic instead of a model's.
3. A meaning check: a second call translates back and compares (negation, direction, missing or
   added facts, severity). On Groq it uses `openai/gpt-oss-120b` (its own free quota); otherwise the
   same model. If the check cannot run, the Arabic is not shown.
4. One retry (on Groq after a minute, for the output limit); then a clear message and the English stays.

A passed translation is kept in this browser for the same English text. Tests (2026-12-03): the
checks stopped every wrong translation seen (flipped negation, reversed direction, repeated word,
dropped "or mitigations"); the meaning check alone missed some, which is why both run.
- Same prompt and checks as the server (`tests/test_assist_parity.py` keeps them identical).
  A browser-made summary is kept in this browser only (last 200 items) and labelled as made
  with the reader's own model; it is never sent to ThreatLens.
- Questions: up to 500 characters, sent as a JSON string in a marked block; the answer is
  shown as plain text, labelled, never saved.

## Checks (step 4.5)

- **Tag cross-check** (proposal 7.3): `python -m threatlens.explain.review crosscheck --out DIR`,
  or maintenance task `explain-crosscheck` (read-only login). Compares the AI's suggested
  categories with the item's own tags; reports agreement per tag and lists each disagreement in
  `crosscheck.csv`. An "AI only" tag the owner confirms goes into
  `tagging/data/tag-corrections.json` (training data). AI tags are never applied by themselves.
- **Ratings**: under each summary, "Was this summary right?" 👍 / 👎 (with a reason: wrong
  fact, missing information, unclear, other). Kept in the browser; "Export my ratings" under
  AI assistant saves a JSON file. `python -m threatlens.explain.review ratings FILE` reports
  them and gate G4.

## Gate G4 (step 4.6)

Rate at least 50 **published** summaries (browser-made ones do not count). G4 passes when at
least 90 % have no "wrong or invented fact" rating. Source links: every published summary
sits above the item's stored sources by design.

## Steps

| Step | What | Live? |
| --- | --- | --- |
| 4.1 | Prompt, checker, Gemini client, queue, table, tests | No (merge applies migration 007: empty table) |
| 4.2 | Maintenance task `explain-sample`: 5 explanations to a run artifact, owner reads them | One dispatch, 5 calls, no database write |
| 4.3 | Hourly explain step (switch: repo variable `EXPLAIN_ENABLED=true`) + publish into month files + detail view | Yes, when the owner sets the variable |
| 4.4 | Reader side: own key or local model in the browser, question box | Browser only; off by default |
| 4.5 | Tag cross-check report; thumbs up/down with export | Read-only task; browser only |
| 4.6 | Gate G4: hand check of 50 | |

## Headline (prompt version 5, 1.1)

The same call also asks for a `headline`: at most 90 characters, for a reader scrolling the
feed ("Firefox flaw lets a web page run code on your computer"). It follows the same rules and
is checked on its own (`clean_headline`: 12-100 characters, plain text, no link, markup or CVE
ID). A headline that fails is dropped and the four-part summary is kept, so no request is
wasted. The page shows it under the source's own title, marked "AI"; the title itself is never
replaced by model text. Explanations stored with prompt version 4 have no headline and are not
asked again (the queue only takes items without an explanation). Before turning this on, run
`explain-sample` with `--batch` and read the headlines: the version-5 prompt has not yet been
tried against the real model.
