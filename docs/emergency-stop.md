# Emergency stop and resume

Use this when something looks wrong and nobody can troubleshoot (for example no AI agent is
available). It needs only a browser, works from a phone, and nothing is lost: each source
remembers where it stopped and catches up on the first run after resuming.

What runs on its own: the `update` workflow (hourly) and the `backup` workflow (nightly), both
started by the Cloudflare Worker `threatlens-trigger` and, as a spare, by GitHub's own schedule.
Neon needs nothing: its database sleeps by itself 5 minutes after the last run.

## Stop everything (2 minutes)

1. Open https://github.com/OWNER/threatlens/actions
2. Left list → **update** → the **⋯** button (top right) → **Disable workflow**.
3. Left list → **backup** → **⋯** → **Disable workflow**.

That is enough: a disabled workflow cannot be started by the schedule or by Cloudflare. The
Cloudflare Worker keeps firing every hour and GitHub refuses each start; its Observability page
then shows an error per hour. That is expected and harmless.

Optional, to silence Cloudflare as well: dash.cloudflare.com → Workers & Pages →
threatlens-trigger → Settings → Trigger events → delete both cron triggers (write down
`7 * * * *`, `42 * * * *` and `23 2 * * *` to add them back).

If you suspect the Cloudflare token leaked, also revoke it: GitHub → Settings → Developer
settings → Fine-grained tokens → `threatlens-cloudflare-trigger` → Delete. A new one can be made
later (docs/external-trigger.md, step 1 and 3).

## Resume

1. https://github.com/OWNER/threatlens/actions → **update** → **Enable workflow**; then the
   same for **backup**.
2. If you deleted the Cloudflare cron triggers, add them back (`7 * * * *`, `42 * * * *` and `23 2 * * *`).
3. Start one run at once instead of waiting for the hour: **update** → **Run workflow** → leave
   *force* unticked → **Run workflow**. It collects everything missed while stopped.
4. The Status page (and the Actions tab) should show a green run within a few minutes.

## Check that it really stopped

- Actions tab: no new `update` run after the stop time.
- Status page: "Last update" grows older than an hour and turns amber, then red. That is the
  expected sign that the service is stopped.
