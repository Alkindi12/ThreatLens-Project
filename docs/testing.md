# Testing

468 tests, 97 % line and branch coverage (25 November 2026). CI fails below 90 %.

## Running them

```
# a local PostgreSQL for the database tests (see CONTRIBUTING.md); without one they skip
export TEST_DATABASE_URL=postgresql://kali@127.0.0.1:5433/threatlens_test
pip install --require-hashes -r requirements/ci.txt
python -m coverage run -m pytest -q && python -m coverage report
```

The suite needs no network: every source is tested against saved sample responses in
`tests/fixtures/` served through a mock transport.

## What CI runs on every push to main and every pull request

| Job | Runner | What it proves |
| --- | --- | --- |
| `pytest` | ubuntu-latest + PostgreSQL 17 service | all tests, including database ones and the backup round trip (the PostgreSQL 17 client is installed for it); coverage floor 90 % |
| `slim` | ubuntu-slim (1 CPU) | the hourly jobs' setup works on the cheap runner (#44): its own Python, the locked install, the tests that need no database, the commands, `gh` |
| `security` | ubuntu-latest | known vulnerabilities in every locked package (pip-audit), risky code (bandit), committed secrets (detect-secrets); also every Monday on its own, so a flaw published later in a locked package is seen in a week without pushes |

Dependabot (`.github/dependabot.yml`) opens one pull request a month that moves the pinned
GitHub Actions to their newest releases. Python packages stay locked by hand (requirements/README.md).

## Issue #16 checklist

| Required | Where it is proved |
| --- | --- |
| Converters, tested against saved samples per source | `test_cisa_kev.py`, `test_cve_program.py`, `test_nvd.py`, `test_msrc.py`, `test_redhat.py`, `test_cisco.py`, `test_ubuntu.py`, `test_cert_eu.py`, `test_hibp.py`, `test_attack.py`, `test_ghsa.py` (plus CVSS v3 maths), `test_news.py` (NCSC, CISA news, CISA advisories), `test_epss.py`; samples in `tests/fixtures/` |
| Update in place | `test_db.py`: identical fetch is unchanged, KEV merges into the same item, severity order, list merge, text precedence, earliest publication date kept, batches and duplicates |
| Watermark and catch-up | `test_collector_framework.py`: first run uses the look-back, the next run asks from the previous watermark, the watermark never moves back, a failure keeps it |
| Tests on every push | `.github/workflows/tests.yml` (push to main, every pull request) |
| CI on Python 3.12 | the `pytest` job (setup-python 3.12); the `slim` job uses the runner's Python 3.12.3 |

## Hostile input and safety

| Threat | Tests |
| --- | --- |
| Huge or endless downloads, gzip and zip bombs, an inner zip whose header lies | `test_security.py`, `test_cve_program.py` |
| Unreadable or malformed records | `test_cve_program.py`, `test_news.py`, `test_collector_framework.py` |
| Network failures: retry, then give up cleanly | `test_http.py`, `test_cli.py` |
| Script in source text reaching the page | `test_site.py`, `test_publish.py` |
| Secrets in logs, the database or `status.json` | `test_security.py` (every login address, the backup passphrase) |
| The local viewer listening beyond this machine | `test_site.py`, `test_cli.py` |
| Logins doing more than their job | `test_roles.py` |
| Losing history to the clean-up | `test_retention.py` |
| Backups: wrong passphrase, tampering, unsafe restore target | `test_backup.py` |

## Found by this check (step 20)

- The redaction filter did not know the backup passphrase or the passwords of the
  reader and retention logins. Fixed: every `*DATABASE_URL` password and the backup
  passphrase are scrubbed.
- A full CVE Program archive that is a plain zip (not a zip inside a zip) was deleted
  before it was read. Today's releases are nested, so it had not happened. Fixed.
