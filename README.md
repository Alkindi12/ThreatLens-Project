<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.png">
    <img src="docs/images/logo.png" alt="ThreatLens" width="440">
  </picture>
</h1>

<p align="center">
  <b>Cyber threat news from trusted public sources, in one self-updating feed.</b><br>
  New CVEs · exploited flaws · vendor patches · data breaches · security news
</p>

<p align="center">
  <a href="https://github.com/Alkindi12/ThreatLens-Project/actions/workflows/tests.yml"><img src="https://github.com/Alkindi12/ThreatLens-Project/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="https://github.com/Alkindi12/ThreatLens-Project/releases/latest"><img src="https://img.shields.io/github/v/release/Alkindi12/ThreatLens-Project?label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776ab" alt="Python 3.12 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-2ea44f" alt="MIT licence"></a>
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="docs/self-hosting.md">Run your own copy</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a>
</p>

**ThreatLens** is an open-source cyber threat news platform. It collects new
vulnerabilities (CVEs), flaws confirmed as exploited, vendor patches and
security news from trusted public sources, stores them in one database in a
common format, and shows them on a single public page that updates itself
twice an hour — with no server to run and no dependence on anyone's
computer.

> **Version 1.2.** 12 collectors (13 public sources) running unattended in the cloud, a dashboard with
> filters, search, watchlist and themes, a category model, plain-language AI summaries (Gemini, with
> Groq as a backup), RSS/JSON feeds, encrypted backups, a status page and a weekly summary email.
> Set up your own copy with [`docs/self-hosting.md`](docs/self-hosting.md).

## Screenshots

The dashboard in its three themes (switch with **Display**). The detail panel on the right opens
when you pick an item.

| Light | Dark | Comic |
| --- | --- | --- |
| [![Light theme](docs/images/theme-light.jpg)](docs/images/theme-light.jpg) | [![Dark theme](docs/images/theme-dark.jpg)](docs/images/theme-dark.jpg) | [![Comic theme](docs/images/theme-comic.jpg)](docs/images/theme-comic.jpg) |

## What it does

| Family | Sources | What you get |
| --- | --- | --- |
| Vulnerabilities | CVE Program (cvelistV5), NVD, GitHub Advisory Database (through OSV) | Every new CVE, with the vendor's severity score first and NVD's second; open-source package flaws with their fixed versions |
| Exploitation | CISA Known Exploited Vulnerabilities, FIRST EPSS | Which flaws attackers are actually using, and how likely each is to be |
| Patches | Microsoft MSRC, Red Hat Security Data, Cisco PSIRT, Ubuntu USN, CERT-EU | "Update now" notices from large vendors |
| Breaches | Have I Been Pwned | Verified data breaches from the last 12 months: accounts, breach date, what leaked |
| News | NCSC (UK), CISA news, advisories and ICS advisories | Headline, short excerpt and a link to the publisher (never the full article). Event and campaign announcements are left out. CERT-FR (French) and NCSC-NL (Dutch) are configured but off: their licences allow reuse, turn them on if your readers read those languages. BleepingComputer, The Hacker News, SecurityWeek, The Record, Krebs on Security and Dark Reading are configured but switched off until their terms allow it |

Every item is converted to one **common format** (type, title, summary,
identifiers, severity, exploited, products, vendors, platforms, categories,
source links, timestamps and a change note), so one feed and one set of
filters work across all sources.

## How it works

```
 Cloudflare Worker cron            GitHub Actions                         Neon (PostgreSQL 18)
 :07 and :42 → update       ┌──────────────────────────────┐  upsert   ┌──────────────────┐
 02:23       → backup  ───▶ │ update: for each due source  │ ────────▶ │ items            │
 (GitHub's own schedule     │  fetch → convert → upsert    │           │ source_state     │
  stays on as a spare)      │  → record watermark          │ ◀──────── │ runs             │
                            │ export (only what changed)   │  read     └──────────────────┘
                            └──────┬───────────────┬───────┘                 │ nightly
                                   │               │                         ▼
              index.json, months/*.json,      retention (weekly):   backup: pg_dump → gpg
              status.json                     >90 days, archived,   (AES-256) → private
                                   │          not exploited         release "backups"
                                   ▼
           release "site-data" → any static host (e.g. GitHub Pages) → your browser
```

Each box uses its own database login with only the rights it needs (see
[Security](#security-and-ethics)).

* **One plug-in per source.** Each collector does the same four steps:
  fetch, convert to the common format, upsert, record the watermark (time of
  last successful fetch). A new source never touches the rest of the system.
* **Catch-up, not loss.** Each run asks for everything since the source's
  watermark, so a delayed or skipped run only costs freshness.
* **Update in place.** An item fetched again updates the stored one. When a
  field really changes (a score arrives, the flaw joins the exploited list) the
  item gets an "Updated" badge with a note saying what changed.
* **Severity order.** Vendor score in the CVE record → NVD → unrated. Nothing
  is estimated.
* **Microsoft patches.** MSRC supplies title, description and score for the
  CVEs Microsoft assigned, and one "Patch / advisory" item per Patch Tuesday.
  Third-party CVEs that Microsoft only ships fixes for (Linux packages,
  Chromium in Edge) gain a link but never overwrite other sources.
* **Red Hat advisories.** Critical advisories, and Important ones that fix an
  exploited CVE, become "Patch / advisory" items. Every advisory marks the
  stored CVEs it fixes with a Red Hat link; Red Hat never rewrites a CVE.
* **Cisco advisories (Stage 2).** Critical and High advisories from Cisco's
  RSS feed become "Patch / advisory" items (headline, short excerpt, rating,
  link). Every advisory adds a Cisco link and rating to the stored CVEs it
  lists; Cisco never rewrites a CVE.
* **Ubuntu notices (Stage 2).** Enrichment only: each Ubuntu Security Notice
  marks the stored CVEs it fixes with an Ubuntu link and "fix available".
* **CERT-EU advisories (Stage 2).** Every CERT-EU security advisory (about
  3 a month, hand-picked serious flaws) becomes a "Patch / advisory" item and
  adds a CERT-EU link to the stored CVEs it names.
* **MITRE ATT&CK (Stage 2).** CISA's joint advisories list the ATT&CK
  techniques the attackers used; each advisory page is read once and the
  detail view shows those techniques with links to attack.mitre.org. Names
  come from a small committed lookup (`scripts/attack_lookup.py`, refreshed
  per MITRE release). No guessing from threat-group names.
* **GitHub advisories (Stage 2).** Reviewed advisories for npm, PyPI, Maven,
  Go, Packagist, crates.io, NuGet, RubyGems and more, read from OSV's public
  files. One with a CVE adds the package, fixed versions and a GitHub link to
  that CVE (GitHub's score only when the CVE has none yet); one without a CVE
  becomes its own item. Malicious-package reports (MAL-*) are not read.
* **Enrichment only.** EPSS adds a daily exploit probability to CVEs that
  other sources already stored; it never creates items. A move counts as an
  update only when it crosses a whole percent.
* **Static site.** The page reads published JSON files; the browser does the
  sorting. No server, nothing to keep awake.
* **The database clears itself.** Once a week (or at once when it nears the
  free quota) items older than 90 days that are already archived in the month
  files are removed from the database. Exploited items always stay; an old CVE
  that becomes exploited comes back, merged with its archived copy.
* **Encrypted backups.** Every night a small backup of the collector state,
  every Sunday a full one, encrypted before upload (`docs/backup.md`).

## Running it

ThreatLens is designed to run in the cloud from this repository, on free plans
($0: GitHub Actions, Neon Free, Cloudflare Workers Free). You do not need to run
anything to use the public page.

**To run your own copy**, follow the step-by-step guide
[`docs/self-hosting.md`](docs/self-hosting.md). Every command is copy and paste: make your copy,
create a free Neon database, set the limited logins, add the optional keys (NVD, Gemini, Gmail
for the weekly email), check everything with `python -m threatlens.doctor --github`, and
switch the scheduled runs on.

Local development needs Python 3.12+ and a PostgreSQL database; see
`CONTRIBUTING.md`.

## Security and ethics

* **Only public information.** No exploit code, ever. News items keep a headline,
  a short excerpt and a link, never the full article.
* **Least privilege.** Four database logins: the owner (migrations and maintenance
  only), the collector (writes items), the reader (export, backups) and
  retention (deletes old, archived, non-exploited items). The three limited logins
  are created with SQL, outside Neon's superuser role, and a workflow checks they work.
* **Untrusted data.** Every fetched field is data, never instructions: the export
  writes only fixed models that refuse unknown fields, publishes only http(s)
  links, and the page shows all text as plain text and loads nothing from outside.
* **SSRF-safe link checker.** `threatlens.linkcheck` refuses this machine and
  private, link-local and reserved addresses, at every redirect.
* **Secrets.** None in the repository (detect-secrets in CI). Keys live in GitHub Actions secrets; a log filter
  redacts passwords and tokens; never typed into chats, issues or command lines.
* **Backups.** Encrypted with gpg (AES-256) before upload, checksum checked before a
  restore and row counts after; restore tested (`docs/backup.md`).
* **Supply chain.** Third-party actions pinned to commit SHAs, Python packages
  installed with `--require-hashes`, pip-audit and bandit in CI, least-privilege
  workflow tokens (`contents: read`). The token the Cloudflare trigger holds can
  only start, re-run or cancel Actions runs on this repository.

Found a problem in ThreatLens itself? See [SECURITY.md](SECURITY.md).

## Roadmap

| Version | What |
| --- | --- |
| 1.0 | Collectors, dashboard, category model, AI summaries, feeds, backups, status page; weekly email as beta |
| 1.1 | A "Briefing" view that shows what to read first; "Fix available" labels; plain-word update notes; same-day repeats folded under one card; cleaner titles and text; CISA industrial control system advisories; weekly check of locked packages |
| **1.2** (this release) | Weekly email out of beta, with an AI "The week in short" paragraph; Groq as a backup AI model and AI usage on the admin page; the reader's own AI assistant with Groq keys and Arabic answers; a Newspaper theme |
| 2.0 (planned) | Docker Compose install; "use the public feed" option so a private copy needs no collectors |

## View the feed on your own machine

```
python -m threatlens.publish --dir site/data       # write the feed files from your database (DATABASE_URL)
python -m threatlens.site serve --data site/data   # open http://127.0.0.1:8000
```

The viewer only accepts connections from your own machine, serves only the
page and the feed files, and is read-only. The page loads nothing from outside
and shows all source text as plain text. File format: `docs/data-format.md`.

## Read it on your phone

Your own private copy of the page on your own free Cloudflare account, behind your own
password, updated by every run: no computer needs to stay on. It carries the last 14 days and
every exploited flaw, sized for a phone. Setup (about 15 minutes, $0, no card):
`docs/phone-site.md`.

## Licence

[MIT](LICENSE) for the code. Source data keeps its own terms; exploit
probabilities are [EPSS scores from FIRST](https://www.first.org/epss/),
produced by Empirical Security. Microsoft data comes from the
[MSRC Security Update Guide](https://msrc.microsoft.com/update-guide/).
Red Hat data is [Red Hat Security Data](https://access.redhat.com/security/data),
licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Open-source advisories are from the
[GitHub Advisory Database](https://github.com/github/advisory-database), CC BY 4.0,
read through [OSV](https://osv.dev/).
NCSC news contains public sector information licensed under the
[Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
Cisco advisories: only the headline, a short excerpt, the rating, CVE ids and a
link to [Cisco's page](https://sec.cloudapps.cisco.com/security/center/publicationListing.x) are stored.
Ubuntu data is Canonical's [Ubuntu Security Notices](https://github.com/canonical/ubuntu-security-notices),
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); only the facts "fixed in Ubuntu" and a link are stored.
CERT-EU advisories are © European Union, reused under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) ([legal notice](https://cert.europa.eu/legal-notice)).
Breach data is from [Have I Been Pwned](https://haveibeenpwned.com/), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
MITRE ATT&CK®: © 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation (licence text in `threatlens/data/attack-enterprise.json`).
CISA material is a work of the US government (17 U.S.C. § 105).
