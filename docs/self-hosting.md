# Run your own ThreatLens

This guide sets up your own copy of ThreatLens from zero, on free plans, under your own
accounts. Every command can be copied and pasted. It takes about 30-45 minutes, most of it
waiting for the first run.

Nothing in the code points at anyone else's copy: the repository, the contact address and the
trigger target all come from your own settings. `python -m threatlens.doctor` checks every step
and never prints a secret.

> **Never paste a password or key into a chat, an issue, a commit or a command line.** Every
> secret below is typed into a hidden prompt (`gh secret set NAME` asks for it) or into a
> website's own form.

## What you need

| What | Used for | Cost | Needed? |
| --- | --- | --- | --- |
| A [GitHub](https://github.com) account + the [`gh` CLI](https://cli.github.com) | Code, scheduled runs (Actions), backups and site data (Releases) | Free | **Yes** |
| A [Neon](https://neon.com) account (or another hosted PostgreSQL) | The database | Free plan: storage and 5 GB data out a month; the 90-day window fits | **Yes** |
| A Linux or macOS terminal with `git`, `python3` (3.12+), `psql`, `openssl` and `xclip` (Linux) | One-time setup of the database logins | Free | **Yes** (setup only) |
| [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) | Faster NVD fetching | Free | Optional (advised) |
| [Gemini API key](https://aistudio.google.com/apikey) | Plain-language AI summaries (`docs/explain.md`) | Free tier; leave billing off | Optional |
| A [Cloudflare](https://dash.cloudflare.com) account | Starts the runs on time + the `/admin` pause switch; your private phone site | Free | Optional (strongly advised: GitHub drops many scheduled runs) |
| A Gmail account with 2-Step Verification | The weekly summary email (**beta**) | Free | Optional |
| A password manager | The backup passphrase | — | Advised |

Install the tools on Debian/Ubuntu/Kali:

```bash
sudo apt install git python3 python3-venv postgresql-client openssl xclip gh
gh auth login            # choose GitHub.com, HTTPS, and log in with your browser
```

## 1. Make your copy

On the ThreatLens GitHub page click **Use this template → Create a new repository** (or
**Fork**). Pick a name, for example `threatlens`. Public or private both work; a public
repository has unlimited Actions minutes, a private one 2,000 a month (enough for hourly runs).

Then, in your terminal (replace `YOUR-NAME/threatlens` with your repository):

```bash
REPO=YOUR-NAME/threatlens
gh repo clone "$REPO" && cd threatlens
gh repo set-default "$REPO"

# Stop the scheduled jobs until the setup is finished (they would fail without a database).
gh workflow disable update.yml
gh workflow disable backup.yml
gh workflow disable digest.yml

python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
```

## 2. Create the database (Neon)

1. Sign in at [console.neon.com](https://console.neon.com) → **New project**. Name it
   `threatlens`, the newest PostgreSQL version offered, a region near you → **Create**.
2. In the project: **Databases → Add database**, name **`threatlens`**, owner: the project's
   owner role (for example `neondb_owner`) → **Create**. It then looks like this:

   ![Neon: the threatlens database on the production branch](images/neon-databases.jpg)

3. Click **Connect**. Choose database **`threatlens`** and that owner role, and copy the
   connection string. It looks like
   `postgresql://neondb_owner:••••@ep-xxx-xxx.c-2.eu-central-1.aws.neon.tech/threatlens?sslmode=require`.
   <!-- pragma: allowlist secret -->
   It must end in `?sslmode=require`.
4. Save it as the **owner** secret (used only for migrations and maintenance). Paste it at the
   hidden prompt:

   ```bash
   gh secret set DATABASE_URL
   ```

5. Write down the **host** (the part between `@` and `/`, e.g.
   `ep-xxx-xxx.c-2.eu-central-1.aws.neon.tech`). Copy it exactly: without the `.c-<number>.`
   part, every login fails as "password authentication failed".

## 3. Create the tables and the limited logins

ThreatLens never runs day to day with the owner login. Three limited logins do the work:
`threatlens_collector` (writes items), `threatlens_reader` (read only: export and backups) and
`threatlens_retention` (deletes old, archived, non-exploited items). See `docs/security.md`.

```bash
gh workflow run maintenance.yml -f task=migrate        # creates the tables
gh run watch "$(gh run list -w maintenance.yml -L 1 --json databaseId -q '.[0].databaseId')"

gh workflow run maintenance.yml -f task=roles-setup    # creates the 3 logins, no passwords yet
gh run watch "$(gh run list -w maintenance.yml -L 1 --json databaseId -q '.[0].databaseId')"
```

Now give the logins passwords. This script makes 3 random passwords, puts the SQL on your
clipboard, tests each login and saves `COLLECTOR_`, `READER_` and `RETENTION_DATABASE_URL` as
secrets. It never prints a password:

```bash
bash scripts/rotate-logins.sh ep-xxx-xxx.c-2.eu-central-1.aws.neon.tech   # your host from step 2.5
```

When it asks: open Neon → **SQL Editor** (database `threatlens`) → click in the editor →
`Ctrl+A`, `Ctrl+V` → **Run** (three `ALTER ROLE` lines, no red error) → `Ctrl+A`, `Delete` →
back in the terminal press Enter.

Confirm GitHub's copies work:

```bash
gh workflow run maintenance.yml -f task=check-logins
gh run watch "$(gh run list -w maintenance.yml -L 1 --json databaseId -q '.[0].databaseId')"
# the log must say: all 3 logins work
```

## 4. Optional keys

| Feature | Get the key | Then run |
| --- | --- | --- |
| NVD (faster CVE details) | [nvd.nist.gov → Request an API key](https://nvd.nist.gov/developers/request-an-api-key); the key arrives by email | `gh secret set NVD_API_KEY` |
| AI summaries | [aistudio.google.com/apikey](https://aistudio.google.com/apikey) → Create API key. Leave billing **off**: the free tier then simply stops at its limit | `gh secret set GEMINI_API_KEY` and `gh variable set EXPLAIN_ENABLED --body true` |
| Backup AI model (1.2) | Your own free key at [console.groq.com](https://console.groq.com) → API Keys. No card needed. Used only when Gemini is busy or out of quota; never share it | `gh secret set GROQ_API_KEY` |
| Links in feeds and emails | Your public page address, if you publish one | `gh variable set THREATLENS_SITE_URL --body https://YOUR-PAGE` |

## 5. Backups (advised)

1. Make a passphrase of 20+ characters and save it in your password manager **first**. Without it
   no backup can ever be restored.
2. Save it and switch backups on:

   ```bash
   gh secret set THREATLENS_BACKUP_PASSPHRASE
   gh variable set THREATLENS_BACKUP --body on
   ```

3. Test a restore once the first backup exists (`docs/backup.md`).

## 6. Weekly summary email (beta)

Once a week (Friday 13:00 UTC) one email sums up the week: newly exploited flaws, breaches, the
vendors with the most serious flaws and rising topics. It is sent only in weeks when something
worth telling happened. Details: `docs/digest.md`. **Beta:** finished and tested, first weeks of
live use still running.

1. On the Gmail account that will **send** the email: turn on
   [2-Step Verification](https://myaccount.google.com/signinoptions/twosv), then create an
   app password at [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords)
   (name it `threatlens`). Google shows 16 letters in 4 groups.
2. Save the settings. `SMTP_USER` must be the **same account** that made the app password. Type
   the app password **without spaces**:

   ```bash
   gh secret set SMTP_USER          # the sending address, e.g. name@gmail.com
   gh secret set SMTP_PASSWORD      # the 16-letter app password, no spaces
   gh secret set DIGEST_TO          # who receives it (several: separate with spaces)
   gh workflow enable digest.yml
   gh variable set DIGEST_ENABLED --body true
   ```

3. Test: `gh workflow run digest.yml -f mode=test` → a short test email arrives (check spam
   too). "The mail server rejected the login" means `SMTP_USER` and the app password do not
   belong to the same account.
4. Preview this week's summary without sending: `gh workflow run digest.yml -f mode=dry-run`
   (the text is in the run's summary).

Another provider: set the variables `SMTP_HOST` and `SMTP_PORT` (465 or 587).

## 7. Check and switch on

```bash
python -m threatlens.doctor --github     # every FAIL must be fixed; WARN = an optional feature left off
gh workflow enable update.yml
gh workflow enable backup.yml
gh workflow run update.yml               # the first run
```

The first update downloads the CVE baseline (about 630 MB, about 15 minutes) and keeps 12 months
of records. Later runs fetch only what changed and take a minute or two.

## 8. On-time trigger (Cloudflare, advised)

GitHub delays or drops many scheduled runs. A free Cloudflare Worker starts them on time. Follow
`docs/external-trigger.md`: a fine-grained GitHub token with **Actions: Read and write** on your
repository only, the Worker code from `ops/trigger-worker.js`, the secret `GITHUB_TOKEN`, the
variable `GITHUB_REPO` = `YOUR-NAME/threatlens`, and these cron triggers:

```
7 * * * *
42 * * * *
23 2 * * *
0 13 * * FRI
```

Write `FRI`, not `5`: Cloudflare counts weekdays from Sunday = 1, so `5` is Thursday.
When it is done, the Worker's **Overview** shows the four cron triggers feeding the Worker, and
the `STATE` KV namespace it uses for the pause switch:

![Cloudflare: the Worker with its four cron triggers and the STATE binding](images/cloudflare-trigger-map.jpg)
 The
optional `/admin` page (pause and resume) is in `docs/admin.md`.

## 9. Watch it

* `gh run list -L 20` shows the latest runs.
* The status page (`docs/status-page.md`) shows the last run, each source and the free-plan
  budget.
* View the feed on your own computer: see "View the feed on your own machine" in the README.
* Read it on your phone, from your own private site: `docs/phone-site.md`.
* Emergency stop: `docs/emergency-stop.md`.

## All secrets and variables

| Name | Kind | Needed? | Set in step |
| --- | --- | --- | --- |
| `DATABASE_URL` | secret | yes (owner login, migrations only) | 2 |
| `COLLECTOR_DATABASE_URL`, `READER_DATABASE_URL`, `RETENTION_DATABASE_URL` | secret | yes (set by the script) | 3 |
| `NVD_API_KEY` | secret | optional | 4 |
| `GEMINI_API_KEY` + variable `EXPLAIN_ENABLED=true` | secret + variable | optional | 4 |
| `GROQ_API_KEY` (backup AI model) | secret | optional | 4 |
| `THREATLENS_SITE_URL` | variable | optional | 4 |
| `THREATLENS_BACKUP_PASSPHRASE` + variable `THREATLENS_BACKUP=on` | secret + variable | advised | 5 |
| `SMTP_USER`, `SMTP_PASSWORD`, `DIGEST_TO` + variable `DIGEST_ENABLED=true` | secret + variable | optional (beta) | 6 |
| variable `DIGEST_AI=true` (AI overview and missing summaries in the email) | variable | optional | 6, `docs/digest.md` |
| `SMTP_HOST`, `SMTP_PORT`, `DIGEST_FROM`, `GEMINI_MODEL`, `GROQ_MODEL`, `EXPLAIN_ARABIC` | variable | optional | 4, 6 |
| Cloudflare: `GITHUB_TOKEN` (secret), `GITHUB_REPO` (text) | Worker settings | advised | 8 |
| `CLOUDFLARE_API_TOKEN` + variables `CLOUDFLARE_ACCOUNT_ID`, `PHONE_KV_ID`, `PHONE_SITE=on` (`PHONE_WORKER_NAME`) | secret + variables | optional | `docs/phone-site.md` |
| Cloudflare: `SITE_PASSWORD` (secret) | phone Worker settings | with the phone site | `docs/phone-site.md` |

## Settings on this computer

`python -m threatlens.doctor` without flags checks only this computer. It needs no network and
never prints a value.

| Variable | For |
| --- | --- |
| `DATABASE_URL` | A local database for running, testing and `threatlens.publish` |
| `THREATLENS_SITE_URL` | The public page address. RSS/JSON feed entries link to it |
| `THREATLENS_CONTACT_URL` | The https address sent to sources in the User-Agent. In Actions it defaults to your repository |
| `NVD_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY` | As above |
| `THREATLENS_BACKUP_PASSPHRASE` | Restoring a backup on this computer |

`--online` also logs in with each of the three limited logins (read only).

## Something went wrong?

| Symptom | Cause and fix |
| --- | --- |
| `password authentication failed` in the login script | The host is missing its `.c-<number>.` part, or the `ALTER ROLE` lines were not run. Copy the host exactly from Neon → Connect, run the script again |
| An update run fails with `failed to resolve host` | A short DNS hiccup at GitHub or Neon; the next run catches up. Only act if it repeats |
| Test email: "the mail server rejected the login" | `SMTP_USER` is not the account that made the app password, or the password has spaces. Save both again |
| No runs at :07 / :42 | GitHub dropped them; set up the Cloudflare trigger (step 8) |
| Neon data out near 80 % | See the budget table on the status page. Publishing less often (drop the `:42` trigger) or a shorter retention window lowers it |
