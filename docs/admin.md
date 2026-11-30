# Admin page

The Cloudflare Worker `threatlens-trigger` serves a small admin page at
`https://<worker address>/admin`. It works from a phone, anywhere, without the computer.

| Button | What it does |
| --- | --- |
| **Pause everything** | Asks you to type PAUSE, then switches off the `update`, `backup` and `digest` workflows on GitHub (this also stops GitHub's spare schedule) and stops the Worker's own hourly starts. Nothing is deleted. |
| **Resume everything** | Asks you to type RESUME, switches the update, backup and weekly summary workflows back on and starts one catch-up update at once. Each source catches up from where it stopped. If GitHub refuses, it stays paused and says why. |
| **Update now** | One update run without waiting for :07. |
| **Quick backup (state)** / **Full backup** | One backup run now (full asks for BACKUP). |
| **Tag corrections** | Add or remove categories on one item, saved in KV and logged; **Download corrections file** for a reviewed pull request (docs/category-model.md). Nothing on the site changes until that is merged. |
| Lists | Last 5 updates, last 5 backups (with links to their logs), and the action log (last 50 actions with time and reason). |

**Restore is not on the page on purpose:** it replaces the database and needs the backup
passphrase, which must never be stored online. Use docs/backup.md on the computer.

While paused, Update now and the backups are refused, and the Status page's "last update"
turns amber, then red, as expected. If no agent and no admin page are available, the manual
stop in docs/emergency-stop.md does the same by hand.

## Security

- The GitHub token stays inside the Worker; the page never sees it.
- Login with `ADMIN_PASSWORD` (at least 20 characters; use a long random one from KeePassXC).
  The page keeps only a 30-minute session in memory (no cookie), sent as a header, so other
  sites cannot act on your behalf. Changing the password ends every session.
- 5 wrong passwords lock that address for an hour; 30 wrong in total lock everyone for an hour.
- Every action is logged (time, action, result, reason). Passwords and tokens are never logged.
- Strict Content-Security-Policy, no outside resources, `noindex`, nothing cached.
- Without `ADMIN_PASSWORD` or `STATE` the admin page answers 404; the hourly trigger still works.

## Setup (once, after gate G1)

1. Cloudflare → Storage & databases → **Workers KV** → Create namespace `threatlens-state` (free plan).
2. Worker `threatlens-trigger` → Settings → **Bindings** → Add → KV namespace → variable name
   `STATE`, namespace `threatlens-state`.
3. Generate a password, save it in KeePassXC first, then Worker → Settings → Variables and
   Secrets → Add → Secret `ADMIN_PASSWORD`.
4. Edit code → replace with `ops/trigger-worker.js` → Deploy.
5. Open `/admin`, log in, check that the lists show the recent runs. Do not test Pause during a
   running update.

Tests: `node ops/trigger-worker.test.mjs` (fake GitHub and KV; no packages needed).
