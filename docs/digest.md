# Weekly summary email

Once a week, on Friday at 13:00 UTC, one email sums up the 7 days before.
**When nothing interesting happened, no email is sent.** It is built from the published feed
files only (`threatlens.weekly`), never the database.

## What counts as interesting

Any one of these is enough:

- a vulnerability first published this week was also exploited this week (CISA KEV). Only
  this week's news counts: an older vulnerability newly added to KEV is left out (design
  decision 2026-11-27);
- a data breach was reported;
- a critical vulnerability with an EPSS score of 10 % or more;
- a linked story: one CVE seen as different kinds of item, for example a CERT bulletin
  plus a vendor fix plus the CVE record.

New critical CVEs on their own are not enough. There are dozens every day.

## What it puts together (correlation)

| Section | How items are linked |
| --- | --- |
| Newly exploited | Items for the same vendor and product become one entry ("Mitel MiCollab: 5 vulnerabilities exploited", with each weakness). For each one: whether a fix or vendor advisory was seen for the same CVE, even one released earlier. |
| Linked stories | This week's items that share a CVE (or other) ID: the bulletin or news that reports it, the vulnerability record, the fix releases, and the exploitation. The bulletin leads. A pile of one vendor's patch releases is not a story. Older items are not pulled in. |
| Vendors | Vendors with the most critical or high vulnerabilities this week, with this week's news that names them. Patch releases are not counted. |
| Rising | Categories that grew by half or more against the previous week (10 items at least). |
| Breaches, EPSS, news | Listed. EPSS leaves out items already listed as exploited. |

Each entry leads with coloured labels (severity, exploited, fix seen or not) and a "why it
matters" line. It then shows "What happened" and "How it happened" from the AI summary, or the
first sentences of the source when there is no summary. It ends with the stored source link and
a link to the item on your page (when `THREATLENS_SITE_URL` is set). No CVE numbers are shown.
The HTML uses the site's comic theme. Correlation means
items share an ID. It does not prove that one caused the other, and the email says so.

## Set up (GitHub Actions)

Outlook.com personal accounts no longer accept app passwords for sending from programs. Use
Gmail, or another provider that still offers app passwords or SMTP keys.

1. **Gmail app password.** Switch on 2-Step Verification for the account. Then go to
   myaccount.google.com → Security → App passwords, create one named "ThreatLens", and copy the
   16 characters. Never use the account password.
2. **Secrets.** In the repository, go to Settings → Secrets and variables → Actions → New
   repository secret, and add:
   - `SMTP_USER`: the Gmail address that sends;
   - `SMTP_PASSWORD`: the app password; <!-- pragma: allowlist secret -->
   - `DIGEST_TO`: where the summary goes (several addresses: separate them with spaces).
3. **Switch on.** Add the variable `DIGEST_ENABLED` = `true`. For a provider other than Gmail,
   also add `SMTP_HOST` and `SMTP_PORT` (465 or 587).
4. **Test.** Go to Actions → *digest* → Run workflow → mode `test` (a short test email), then
   mode `dry-run` (shows this week's summary in the run, without your address).
5. The Cloudflare Worker starts the Friday run (`0 13 * * FRI` on Cloudflare; GitHub writes Friday as `5`). GitHub's schedule is a spare. A
   second run in the same week is skipped. Pausing from `/admin` stops it too.

Check with `python -m threatlens.doctor --github`.

## AI in the summary (optional, 1.2)

With the variable `DIGEST_AI` = `true` and your own `GEMINI_API_KEY` and/or `GROQ_API_KEY`, a step
before the email (`python -m threatlens.weekly_ai`) does two things:

- **Fills the gaps.** Items the email shows without an AI summary (often breaches and news) get
  one, with the same checks as the hourly summaries. They are stored, so the page shows them too.
- **The week in short.** Three to five plain sentences at the top of the email, written only
  from the week's facts. Code checks the answer: no CVE ID, link or markup, and no number or name
  that is not in the week's data. A rejected answer is asked for once more, then left out.

When the step fails the email still goes out, without these parts. Each call is counted on the
admin page. `python -m threatlens.weekly_ai --data site/data --plan` shows what it would do,
without calling a model.

## On your own computer

The same summary can be run locally from a settings file:
`python -m threatlens.digest --data site/data --dry-run` (see `--help` for the file format).
The file must be `chmod 600`: ThreatLens refuses a file that other users can read. Daily and
alert rhythms and a watchlist view also exist for local use.

Mail goes only over TLS (port 465, or 587 with STARTTLS). All text comes from sources and is
escaped. Links are only the items' stored http(s) source links and your own page.
