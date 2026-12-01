# Feed data format (format 1)

Written by `python -m threatlens.publish --dir <folder>`. Every file is UTF-8
JSON with a `"format": 1` field. Times are UTC ISO 8601 ending in `Z`.

| File | Holds | Typical size (12 months) |
| --- | --- | --- |
| `index.json` | Compact cards for the feed | ~10-13 MB, ~1-1.5 MB compressed |
| `months/YYYY-MM.json` | Full items published in that month | up to a few MB each |
| `manifest.json` | Export cursor, per-month counts and SHA-256, item → month, `cards_have_exploited_since` (index cards carry the KEV date; an older index is filled in once from the month files), `text_cleaned_v2` (titles and descriptions cleaned for readers and `fix` set; older files are upgraded once from the files themselves) | ~1-3 MB |
| `status.json` | Latest run, each source's health, database size | ~2 KB |

## index.json

```json
{"format": 1, "generated": "2026-11-17T12:00:00Z", "window_days": 90, "count": 21188, "items": [Card, ...]}
```

An item is in the index when it is **exploited** (at any age: the whole known-exploited
list), was **published** in the last 90 days, or was **visibly changed** in them (it has
a change note dated in the window). A first EPSS score is enrichment, not a visible
change: it never brings an old CVE into the index. A CVE that the CVE Program (or NVD)
**rejects** after it was stored is never in the index, whatever else applies: its
month-file copy keeps `extra.cve_state = "REJECTED"` and `extra.rejected_by`. Cards are
sorted by `changed`, newest first.

**Card**

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | `cve:CVE-…`, `advisory:RHSA-…` / `advisory:MSRC-…` / `advisory:GHSA-…` / `advisory:CISCO-SA-…` / `advisory:CERT-EU-…`, or `url:<hash>` |
| `type` | string | `vulnerability`, `exploited_vulnerability`, `patch`, `news` (later: `attack`, `breach`) |
| `title` | string | Plain text |
| `ids` | string[] | First 3 identifiers (CVE ids, advisory ids) |
| `published` | string | When the source published it (earliest date any source gives) |
| `changed` | string | Last visible change (or first seen) |
| `note` | string or null | What changed last, e.g. `exploited: no → yes` |
| `sev` | string | `critical`, `high`, `medium`, `low`, `unrated` |
| `score` | number or null | CVSS 0-10 |
| `exploited` | boolean | Known to be exploited (CISA KEV or the vendor) |
| `epss` | number or null | FIRST EPSS probability 0-1 |
| `vendors`, `products` | string[] | First 3 of each |
| `platforms`, `categories` | string[] | Tags (rule-based tagging, issue #11) |
| `sources` | string[] | Collector names that contributed |
| `month` | string | `YYYY-MM`: the months file holding the full item |
| `exploited_since` | string, optional | Date added to CISA KEV (`YYYY-MM-DD`). Left out when unknown, to keep the file small. The page's "exploited, new in 7 d" counter uses it, so an old CVE added to KEV this week counts. |
| `lead` | string, optional | One line shown under the title: the AI headline when the item has one, else for news and breaches the first sentence of the source's own excerpt. Left out otherwise. |
| `lead_ai` | `true`, optional | The lead was written by the AI model (the page marks it "AI"). |
| `fix` | `true`, optional | A fix is known: a vendor advisory, Microsoft's monthly release for Microsoft's own flaws (not for Chromium, Linux or other software Microsoft ships), a Red Hat or Ubuntu fix, or a GitHub advisory package with a fixed version. Left out when not known. |

## months/YYYY-MM.json

```json
{"format": 1, "month": "2026-11", "count": 9876, "items": [FullItem, ...]}
```

Items are grouped by the month they were **published** and sorted by `id`.

Month files are the archive. The database keeps about 90 days (issue #24,
`threatlens.retention`); older items exist only here, in the published release and
in the backup. An old item that becomes exploited is stored again, and its month
copy is merged with what the archive knew (`first_seen` stays the original).
A FullItem is a Card plus:

| Field | Type | Meaning |
| --- | --- | --- |
| `summary` | string | Plain text; news holds only the feed excerpt (≤ 300 characters) |
| `all_ids`, `all_vendors`, `all_products` | string[] | Full lists |
| `countries`, `sectors` | string[] | Tags (later stages) |
| `origin` | string or null | Who gave the score: `vendor`, `nvd` (later: `estimated`) |
| `exploited_since` | string or null | Date added to CISA KEV |
| `extra.kev_removed` | string (date) | CISA removed the entry from KEV on this date; `exploited` was cleared (unless `extra.msrc_exploited`) |
| `extra.msrc_exploited` | boolean | Microsoft's own advisory says "Exploited: Yes" |
| `first_seen` | string | When ThreatLens first stored it |
| `links` | object[] | `{"source", "url", "fetched"}`; only `http(s)` URLs are ever written |
| `extra` | object | Source details (KEV due date, Microsoft release, publisher and licence of a news item, …) |
| `explanation` | object, optional | Stage 4 AI explanation (docs/explain.md): `what_happened`, `how_it_works`, `who_is_affected`, `what_to_do` (plain text, 1-1,000 characters each), `label` ("AI-generated summary"), `model`, `created` (UTC). Left out when the item has none. AI-written text: show it as plain text, labelled, next to the item's sources. |

## status.json

```json
{"format": 1, "generated": "…", "db_bytes": 69864595, "repo": "owner/threatlens",
 "run": {"id": 20, "started": "…", "finished": "…", "result": "ok", "sources_run": ["…"],
         "added": 0, "updated": 0, "duration_s": 3.2},
 "sources": [{"source": "nvd", "last_run": "…", "last_success": "…", "failures": 0, "error": null}],
 "publish": {"mode": "incremental", "changed_items": 3, "months_written": ["2026-11"], "index_count": 21188},
 "metrics": {"runs_24h": 24, "success_rate_24h": 1.0, "items": 31250, "db_bytes": 151000000,
             "budget_share": {"GitHub Actions minutes (est.)": 0.76, "Neon compute (est.)": 0.07,
                              "Neon data out (est.)": 0.11, "Neon storage": 0.15}}}
```

`repo` is the copy's GitHub repository (`$GITHUB_REPOSITORY`, set by GitHub
Actions), used only for the status page's "GitHub Actions" link; `null` when the
publish ran outside Actions or the value is not a plain `owner/name`.

`metrics` covers the last 24 hours (issue #17): counts, sizes and each free-plan
budget's projected monthly share (estimates; see `threatlens.report`).

`publish.mode` is `full` (no usable previous files), `incremental` (only items
written since the last export were read), or `no-change` (data files untouched;
only `status.json` rewritten). Source errors are cut to 300 characters.

## Rules for anything that displays these files

- **All text is untrusted.** Titles, summaries, notes, tags and `extra` values
  come from outside sources. Insert them as text (`textContent`), never as
  HTML (`innerHTML`), and never pass them to `eval`, `Function` or a URL.
- **Links:** use only `links[].url` and the source pages they point to; open
  them with `rel="noopener noreferrer"`. The exporter already drops anything
  that is not `http://` or `https://`.
- **Attribution:** show each news item's `extra.publisher` and `extra.licence`
  (and `extra.licence_url` when present).

## How the export stays cheap

Each export reads only items written since the previous one (`items.updated_at`,
migration 004) and merges them into the previous files; a month file is
rewritten only when one of its items changed. A full export of 12 months reads
about 120 MB from the database; an hourly incremental export reads a few
hundred kilobytes. Neon's free plan allows 5 GB of data out per month.

## Feeds (Stage 5)

`feed.xml` (RSS 2.0) and `feed.json` ([JSON Feed 1.1](https://jsonfeed.org/version/1.1)): the
newest 100 items by publication time. `critical.xml` and `critical.json`: only exploited or
critical items, newest first. An old CVE that becomes exploited counts from its CISA KEV date.
They are written with `index.json` from the same cards (no extra database reads), about 50 KB
each.

One entry per item, with the item id as guid or id, so a reader shows each item once. Entries
link to `<site>#item=<id>` when the repository variable (or local setting)
`THREATLENS_SITE_URL` is a plain https address; otherwise they carry no link. All text is
treated as untrusted: RSS descriptions are HTML-escaped text, and titles have every `<` that
could open a tag replaced.
