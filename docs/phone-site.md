# Read it on your phone (your own private site)

Your own copy of the ThreatLens page on **your own free Cloudflare account**, behind **your own
password**. No computer needs to stay on: every update run sends the newest items to Cloudflare.
Each person runs their own copy: you cannot log in to anyone else's, and nobody can see yours.

It uses the Cloudflare account you may already have for the on-time trigger (step 8 of
`docs/self-hosting.md`). Cost: **$0**, no payment card.

## What you get

- The feed page as on your computer, sized for a phone, at
  `https://threatlens-phone.<your-name>.workers.dev`.
- The **phone edition** of the data: every item published in the last **14 days** plus **every
  exploited flaw**. That is about 11,000 items; the list is about 0.7 MB to download, and opening
  an item loads a small file for that day instead of a whole month. (The full feed is too big for
  a phone and over Cloudflare's 25 MB file limit.)
- Login with your password; the phone stays logged in for 30 days.
- AI summaries as on the computer. "Explain with my AI model" works on the phone too: your Gemini
  key is kept in that phone's browser only (`docs/explain.md`).

## Security

| What | How |
| --- | --- |
| Nothing without the password | A small Worker (`ops/phone-worker.js`) answers **every** request first; no page or data file is served without a valid login. Until you set the password the site serves nothing at all. |
| The password | Your own, 16+ characters (20+ from a password manager advised), stored as a Cloudflare secret. ThreatLens and GitHub never see it. |
| Guessing | 5 wrong tries lock that address for an hour; 30 wrong tries in all lock everyone for an hour. |
| The login | A signed cookie (HMAC-SHA256), 30 days, `HttpOnly`, `Secure`, `SameSite=Lax`, `__Host-` prefix. Changing the password logs every device out. The login form only accepts a request from the site itself. |
| The page | The same strict Content-Security-Policy as the local viewer, plus HSTS, `noindex` and no caching by shared caches. Read only: GET and HEAD. Preview URLs are switched off. |
| The Cloudflare token | A GitHub secret, used by one workflow step only, masked in logs. Give it only **Workers Scripts: Edit** on your account. |

Optional extra layer: Cloudflare Access (an email one-time code before the password page) is one
click in the Worker's **Settings → Domains & Routes → Enable Cloudflare Access**. It needs the free
Zero Trust plan, which asks for a payment card when you sign up (no charge up to 50 users).

## Set it up (about 15 minutes)

1. **KV namespace** (counts failed logins): Cloudflare dashboard → **Storage & databases → Workers
   KV → Create instance**, name `threatlens-phone-state` → **Create**. Copy its **ID** (32 letters
   and numbers).
2. **Account ID**: dashboard → **Workers & Pages**; the **Account ID** is on the right (also the
   32 characters after `dash.cloudflare.com/` in the address bar).
3. **API token**: top right → **Profile → API Tokens → Create Token → Create Custom Token**.
   Name `threatlens-phone`; Permissions: **Account → Workers Scripts → Edit**; Account Resources:
   **Include → your account** → **Continue to summary → Create Token**. Copy the token (it is shown
   once).
4. **Save them in your GitHub repository** (the token at the hidden prompt):

   ```bash
   gh secret set CLOUDFLARE_API_TOKEN                          # paste the token
   gh variable set CLOUDFLARE_ACCOUNT_ID --body YOUR-ACCOUNT-ID
   gh variable set PHONE_KV_ID --body YOUR-KV-NAMESPACE-ID
   gh variable set PHONE_SITE --body on
   ```

5. **First upload**: `gh workflow run update.yml`, then open the run: the **Phone site** step
   ends with `deployed Worker threatlens-phone`. The site now answers "Not set up yet": that is
   the safe default until the password exists.
6. **The password**: make one in your password manager (20+ characters). Dashboard → **Workers &
   Pages → threatlens-phone → Settings → Variables and Secrets → Add**: Type **Secret**, Name
   `SITE_PASSWORD`, Value: the password → **Deploy**. Later uploads keep it.
7. **On your phone**: open `https://threatlens-phone.<your-name>.workers.dev` (the address is on
   the Worker's page), log in, and use the browser's **Add to Home screen** for an app icon.

`python -m threatlens.doctor --github` checks the settings (`PHONE_SITE` on but a setting
missing = FAIL).

## Day to day

- Every update run that changed something rebuilds the phone edition and uploads only the files
  that changed (Cloudflare keeps the rest by hash): a few seconds of runner time. A Cloudflare
  problem never fails the run; the step's log says what went wrong.
- Log out on a device: open `/logout` and press the button.
- Change the password: edit `SITE_PASSWORD` in the dashboard. Every device must log in again.
- Switch it off: `gh variable set PHONE_SITE --body off` (the site keeps its last data), or delete
  the Worker in the dashboard.
- Another name: `gh variable set PHONE_WORKER_NAME --body my-name` (a-z, 0-9, `-`).

## From your own computer

The same two commands the workflow runs, for example to test before switching it on. They read
the full feed files (`threatlens.publish`, or the `site-data.tar.gz` of your `site-data` release):

```bash
python -m threatlens.phone build --data site/data --out build/phone        # --days 1-90, default 14
CLOUDFLARE_ACCOUNT_ID=... PHONE_KV_ID=... python -m threatlens.phone deploy --dir build/phone
# deploy reads CLOUDFLARE_API_TOKEN from the environment: export it from your password manager,
# never type it on the command line
```

`python -m threatlens.site serve --data build/phone/data` shows the phone edition locally.

## Something went wrong?

| Symptom | Cause and fix |
| --- | --- |
| `upload session: HTTP 403 (10000: Authentication error)` | The token is wrong, expired, or lacks **Workers Scripts: Edit** on this account. Make a new one (step 3) and save it again |
| `CLOUDFLARE_ACCOUNT_ID must be the 32-character account id` | Copy the Account ID again (step 2), not the email or the account name |
| The site says "Not set up yet" | `SITE_PASSWORD` is missing or shorter than 16 characters, or the KV binding is missing (step 6, or run step 5 again) |
| "Too many wrong tries" | Wait an hour. If it was not you, change the password |
| The Phone site step is skipped | `PHONE_SITE` is not `on`, or the run changed nothing (the next change uploads) |
| `is over Cloudflare's 25 MiB limit` | A very busy period: lower `--days` (only from your computer for now) |
