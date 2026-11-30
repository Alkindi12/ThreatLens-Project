# Security guide

ThreatLens reports on security, so it has to be safe to run. This page says, in
plain words, what it touches, what it never does, and how to run it safely. No
software can be guaranteed unbreakable; the aim is to remove the realistic risks
and be open about the rest. To report a problem, see [SECURITY.md](../SECURITY.md).

## What ThreatLens touches

| It… | Details |
| --- | --- |
| Reads public sources over HTTPS | CVE Program, NVD, CISA, FIRST EPSS, Microsoft, Red Hat, Cisco, Ubuntu, CERT-EU, Have I Been Pwned, GitHub advisories (OSV bucket), NCSC. Certificates are always checked. |
| Writes to one database | The PostgreSQL database you give it in `DATABASE_URL`. |
| Writes files | The feed files in the folder you pass to `publish --dir`. Downloads go to a temporary folder (or `THREATLENS_TMP`) and are deleted after use. |
| Serves a page on your machine only | `python -m threatlens.site serve` listens on 127.0.0.1. |

## What it never does

- **No tracking, no telemetry.** It sends nothing about you anywhere. The only outgoing requests are to the public sources above, identified as `ThreatLens/<version>`.
- **No open ports to the network.** The viewer refuses to listen on anything but this machine, and answers only requests addressed to 127.0.0.1 or localhost (this blocks DNS-rebinding tricks from other web pages).
- **No code from the sources runs.** Feed text is stored as data and shown as plain text. The page has a strict Content-Security-Policy: no inline code, nothing loaded from outside.
- **No full articles.** News is headline, a short excerpt and a link.

## Protections in the code

| Risk | Protection |
| --- | --- |
| A source sends something huge (or a "zip bomb" / "gzip bomb") | Size limits on every download, on every unpacked file and on each zip member; a member that packs suspiciously well is refused. The run for that source fails; nothing is half-written. |
| Hostile XML in a news feed | Parsed with `defusedxml` (refuses entity tricks), 5 MB limit. |
| Text that tries to run in the page | Shown only as text (`textContent`), never as HTML; only `http(s)` links, opened with `noopener noreferrer`. Tests fail if the page code ever uses `innerHTML`, `eval` or inline code. |
| A secret ending up in a log or the public status file | Every log line, stored error, run note and `status.json` passes through a redaction filter (database passwords, API keys, tokens, Authorization headers). |
| SQL injection | Every query sends values separately from the SQL text; identifiers are quoted by psycopg. |
| A tampered or vulnerable library | Every dependency is pinned to an exact version with a SHA-256 checksum (`requirements/*.txt`); CI installs nothing else and checks them against known vulnerabilities (pip-audit) on every pull request. |
| Risky code or a committed secret | Bandit and detect-secrets run on every pull request. |
| A leaked database password | Separate logins: `threatlens_collector` cannot delete rows or change tables; `threatlens_reader` can only read; `threatlens_retention` can only delete archived items and vacuum them. See below. |
| A backup read by the wrong person | Backups are encrypted (AES-256) before they touch the disk, with a passphrase only the owner holds; the upload job never sees the database secret or the passphrase. Safe even after the repository goes public. See `docs/backup.md`. |
| Losing history to the clean-up | Retention removes an item only when the last *published* manifest proves its month file holds an up-to-date copy; exploited items are never removed; a full export keeps archived items from the previous files and reports any it cannot find. |
| A tampered GitHub Action | Every action is pinned to a full commit SHA; workflow tokens are read-only except the one publishing job, which never sees the database secret. |
| Malicious tagging rules | Rule files hold plain words, not patterns; they are validated when loaded. |

## Running it safely on your own machine

1. **Database:** use a PostgreSQL that only listens on localhost, with a password
   (`scram-sha-256`). The development database described in the project notes uses
   `trust` (no password) on localhost; that is for development only.
2. **Secrets:** put `DATABASE_URL` and `NVD_API_KEY` in your environment or in a
   `.env` file. `.env` is ignored by git; never commit it.
3. **Least privilege:** run migrations as the owner, then create the three limited logins:

   ```
   python -m threatlens.roles setup --dsn "$OWNER_DATABASE_URL"
   ```

   Set a password for each login in your database (Neon: the Roles page; or
   `ALTER ROLE threatlens_collector PASSWORD '…'` in your own session). Use the
   collector's address for `threatlens.run`, the reader's for `threatlens.publish`,
   the retention login's for `threatlens.retention` (GitHub secret
   `RETENTION_DATABASE_URL`). `--vacuum-full` needs the owner's address.
4. **Viewer:** `python -m threatlens.site serve --data site/data`, then open
   http://127.0.0.1:8000. It cannot be reached from other machines.
5. **Updates:** pull new versions from the repository; the lock files change only
   through reviewed pull requests.

## Known limits

- Source data is only as trustworthy as the source; ThreatLens shows where each fact came from.
- The local viewer is a simple Python HTTP server, meant for one user on one machine. Do not expose it to a network.
- GitHub's private vulnerability reporting needs a public repository; until launch, see SECURITY.md.
