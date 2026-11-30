# Backups and restore

ThreatLens keeps two copies of its data:

1. **The published month files** (`months/YYYY-MM.json`, issue #13): every item ever
   collected, including those retention removed from the database.
2. **Encrypted database backups** (issue #15): the `backup` workflow, in the private
   release `backups`.

| Kind | When | Holds | Size out of Neon |
| --- | --- | --- | --- |
| `full` | Sunday 02:23 UTC | every table | ~150 MB (after retention) |
| `state` | other nights | source watermarks and cursors, runs, retired ids, retention log | a few hundred KB |

The newest 4 full and 7 state backups are kept. Each file `threatlens-<kind>-<date>.dump.gpg`
has a plain `.json` beside it: SHA-256, row counts, migrations, versions.

## Switching it on

1. Choose a passphrase of 20+ characters and **save it in a password manager first**
   (KeePassXC, Bitwarden), *before* pasting it into GitHub. Without it no backup can ever
   be read, and GitHub never shows a secret again once saved. Lesson of 2026-11-22: the
   first passphrase went straight from the clipboard into GitHub and was never saved, so
   the first full backup could not be opened; the passphrase was replaced, a new full
   backup made and restore-tested, and the unreadable one deleted.
2. Repository secrets: `THREATLENS_BACKUP_PASSPHRASE` and `READER_DATABASE_URL` <!-- pragma: allowlist secret -->
   (the read-only `threatlens_reader` login; see `docs/security.md`).
3. Repository variable `THREATLENS_BACKUP` = `on`.
4. Run the workflow once by hand (Actions → backup → Run workflow, kind `full`) and
   do a test restore as below.

## Restore

**pg_restore must be version 18** (Neon runs PostgreSQL 18; an older pg_restore refuses the
file). On Kali, when the installed client is older and `sudo` is not at hand, PostgreSQL 18
can be unpacked into a folder without installing it (as done for the 2026-11-22 test):
download `postgresql-client-18` and `libpq5` from Kali's package index, check each file's
SHA-256 against the signed index (`gpgv` with `/usr/share/keyrings/kali-archive-keyring.gpg`),
`dpkg-deb -x` them into a folder, then put its `usr/lib/postgresql/18/bin` first on `PATH` and
its `usr/lib/x86_64-linux-gnu` in `LD_LIBRARY_PATH`. pg_restore 18 restores into a local
PostgreSQL 17 server for a test. Delete the folder afterwards.

Last tested: 2026-11-22, full backup of that day → local test database, all 111,426 items
and every table count matched.

Needs `pg_restore` of the server's version or newer and `gpg`.

```
# 1. download the newest full backup and, if newer, the newest state backup, with their .json
gh release download backups --repo OWNER/threatlens --pattern 'threatlens-full-2026-11-22.dump.gpg*' --dir restore
gh release download backups --repo OWNER/threatlens --pattern 'threatlens-state-2026-11-24.dump.gpg*' --dir restore

# 2. an EMPTY database (Neon: a new branch or database; locally: createdb)
# 3. restore: checksum checked first, row counts checked after
export THREATLENS_BACKUP_PASSPHRASE='…'      # from your password manager
python -m threatlens.backup restore --dsn "$OWNER_DATABASE_URL_OF_THE_EMPTY_DB" \
    restore/threatlens-full-2026-11-22.dump.gpg restore/threatlens-state-2026-11-24.dump.gpg

# 4. logins and grants are not in backups: re-create them, then set their passwords
python -m threatlens.roles setup --dsn "$OWNER_DATABASE_URL_OF_THE_EMPTY_DB"
```

Point `DATABASE_URL` (and the other login secrets) at the restored database. Items
written after the full backup come back on their own: each collector re-fetches
everything since its restored watermark.

## What a restore refuses

- a file whose checksum does not match its `.json` (damaged or replaced);
- a wrong passphrase (nothing is written);
- a full restore into a database that already has ThreatLens tables (`--force` overrides);
- a state backup whose migrations differ from the target's (run `python -m threatlens.migrate` first).
