# External trigger (Cloudflare Worker cron)

GitHub runs `schedule` workflows on a best-effort basis and drops many of them under
load: on 2026-11-21/22 only 2 of 14 hourly `update` slots fired and the 02:23 backup did
not run at all. Runs started through the API (`workflow_dispatch`) start at once, so a
free Cloudflare Worker with cron triggers starts them every hour. GitHub's own schedule
stays on as a spare: when both fire, the `update` concurrency group queues the second run,
and a run that finds no source due finishes in seconds.

Missed runs never lose data (each source keeps its own watermark); they only make the
feed older.

## Cost and risk

- Cloudflare Workers Free: 100,000 requests a day, cron triggers included, no card. We use
  25 a day.
- Unforced API starts run on `ubuntu-slim`, the same as scheduled runs. Only a start with
  `force` ticked uses the standard runner (`update.yml`).
- The token can only start, re-run or cancel Actions runs on this one repository. It
  cannot read code, secrets or the database. A leaked token could at worst burn the $12 of
  included minutes, after which GitHub blocks runs; there is no bill without a card.

## Setup

1. **GitHub token.** github.com → Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token.
   - Name `threatlens-cloudflare-trigger`, expiration 90 days.
   - Repository access: *Only select repositories* → `OWNER/threatlens`.
   - Repository permissions: **Actions: Read and write**. Nothing else (Metadata: Read is
     added automatically).
   - Generate, copy it once, paste it straight into step 3. Do not save it elsewhere; a
     new one can be made at any time.
2. **Worker.** dash.cloudflare.com → Workers & Pages → Create → Worker ("Hello World") →
   name `threatlens-trigger` → Deploy → Edit code → replace everything with
   `ops/trigger-worker.js` → Deploy.
3. **Secret.** Worker → Settings → Variables and Secrets → Add → type *Secret*, name
   `GITHUB_TOKEN`, value = the token → Deploy. Then Add → type *Text*, name `GITHUB_REPO`,
   value = your repository as `owner/name` (for example `OWNER/threatlens`) → Deploy.
   The Worker has no repository built in: without `GITHUB_REPO` every trigger fails with
   "GITHUB_REPO is not set" and starts nothing. **Upgrading an older Worker** (code from
   before Stage 5, which had the repository written in): add `GITHUB_REPO` first, then paste
   the new code.
4. **Cron triggers.** Worker → Settings → Trigger events → Add → Cron triggers:
   `7 * * * *`, `42 * * * *`, `23 2 * * *` and `0 13 * * FRI` (UTC; the last is the Friday weekly summary. Write `FRI`, not `5`: Cloudflare counts weekdays from Sunday = 1, so `5` is Thursday). The :42 run was added on 2026-11-23:
   the CVE Program publishes its hourly release at about :21-:33, so :07 alone saw new CVEs
   35 minutes late (90 % within 111 min against the 120-min G1 target) and news waited up to an hour.
5. **Check.** The next :07 should show a new `update` run with event `workflow_dispatch`
   (`gh run list -w update -L 3`). Cloudflare shows each firing under the Worker's logs /
   past cron events; a GitHub refusal shows as a failed event with the HTTP status.

## Upkeep

- The token expires after 90 days: GitHub emails a week before. Make a new one and replace
  the secret (step 3).
- The Worker code and cron times must match `ops/trigger-worker.js`. If they change here,
  paste the new code into the Worker.
- To stop it: Worker → Settings → Trigger events → delete the crons (or delete the Worker),
  and revoke the token on GitHub.
