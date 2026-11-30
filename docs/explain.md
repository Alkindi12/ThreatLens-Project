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
- Free-tier daily limits are not published in advance; they show in AI Studio. HTTP 429 stops
  the batch for that run; the queue continues on the next run.

## Safety

| Risk | Control |
| --- | --- |
| Prompt injection in advisory text | Source text is sent as a JSON string inside a marked data block; the instructions say it is data. Answers are checked in code, not trusted. |
| Invented facts | "Only from the advisory", `Not yet disclosed.` when unknown; any CVE ID in the answer must be one of the item's own identifiers. G4 hand-checks 50. |
| Malicious links or markup | Answers with a URL, HTML, markdown or code are rejected. The page shows the item's stored source links, never model text as HTML. |
| Attack instructions | Defensive-only rule in the prompt; code and commands rejected by the checker. |
| Key leak | Key only in the `x-goog-api-key` header (never in a URL); `redact` masks it in every log and error. |

## Storage

Table `explanations` (migration 007), one row per item, `ON DELETE CASCADE` so retention removes
it with its item. `source_hash` records what the model saw. The migration grants the collector
(write) and reader (read, needed by the nightly `pg_dump`) logins itself, because the hourly
run applies migrations on its own.

## Queue

Items with a summary of 80+ characters and no explanation, published in the last 14 days or
exploited, rejected CVEs left out. Order: exploited, critical, exploit chance, score, newest.
At most `--limit` per run (default 5, about 120 a day at 24 runs), to stay inside the free quota
and keep Neon data out small (~2-3 KB per explanation).

## Reader side (step 4.4)

Items outside the hourly queue, and the question box, use the **reader's own model**, set in
"AI assistant" on the feed page (`threatlens/web/assist.js`):

| Choice | Where requests go | Notes |
| --- | --- | --- |
| Off (default) | nowhere | Hourly summaries still show. |
| Gemini, own key | `generativelanguage.googleapis.com`, key in the `x-goog-api-key` header | Key kept for this tab only, unless "Remember on this device" (then `localStorage`). "Forget key" removes it. |
| Local model (Ollama) | `http://127.0.0.1:11434` or `http://localhost:11434` only | No key. Ollama must allow the page: `OLLAMA_ORIGINS=<page address> ollama serve`. |

- The page's CSP `connect-src` allows exactly those three origins besides itself.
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
