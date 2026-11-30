# Contributing to ThreatLens

Thanks for your interest. ThreatLens is in Stage 1 (Foundation); the
contribution process will grow with the project. For now:

## Ground rules

* **Public information only.** Never add exploit code, links to stolen data,
  or content from criminal leak sites.
* **Fetched text is untrusted.** Escape it before it reaches HTML and never
  execute it.
* **No secrets in the repo.** Keys and connection strings live in GitHub
  Actions secrets or a local `.env` that is git-ignored.
* **Small pull requests.** One step per branch, clear commit messages, tests
  for anything that converts or stores data.

## Adding a source (the four-step pattern)

Every collector is a plug-in with the same shape:

1. **fetch** — download what is new since the source's watermark, respecting
   its rate limits and terms of use (check them first and note them in the PR);
2. **convert** — turn each record into the common item format;
3. **upsert** — store it, updating in place if it already exists;
4. **watermark** — record the time of the last successful fetch.

In code that is one small subclass of `threatlens.collectors.base.Collector`
in `threatlens/collectors/<name>.py`, plus one entry in `_MODULES` in
`threatlens/collectors/__init__.py`:

```python
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from .. import http
from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector


@register
class ExampleCollector(Collector):
    name = "example"                       # also the `source` value stored on items
    interval_minutes = 60                  # a run skips this source until it is due
    initial_lookback = timedelta(days=365) # first-run window; None = fetch everything

    def fetch(self, since: datetime | None) -> Iterable[Any]:
        # self.http is a shared httpx client; http.get() retries 429/5xx with backoff
        resp = http.get("https://example.test/api", client=self.http,
                        params={"since": since.isoformat()} if since else None)
        yield from resp.json()["records"]
        # For a feed that is one whole file (KEV, EPSS), use self.conditional_get(url)
        # instead: it sends the stored ETag / Last-Modified and returns None on 304.
        # For a large file, http.download(url, path, client=self.http) streams it to disk
        # (set THREATLENS_TMP to choose where; the default system temp may be a RAM disk).

    def convert(self, raw: Any) -> Item | None:
        return Item(id=item_id(cve=raw["cve"]), type=ItemType.VULNERABILITY,
                    title=raw["title"], identifiers=[raw["cve"]],
                    published_at=raw["published"],
                    sources=[SourceRef(source=self.name, url=raw["url"], fetched_at=datetime.now(timezone.utc))])
```

The base class does the rest: due-check, the `since` value (watermark, or the
look-back on the first run), batching into the database, failure recording and
the per-source report. One failing record is dropped and counted; one failing
source never stops the others. Set `THREATLENS_INITIAL_LOOKBACK_DAYS` to
shorten the first run while developing. Run it with:

```bash
python -m threatlens.run --list
python -m threatlens.run --source example --force
```

A full "how to add a source" guide is planned for Stage 6.

## Development setup

Python 3.12+ and a PostgreSQL 17+ database you can drop and recreate.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
export TEST_DATABASE_URL=postgresql://USER@127.0.0.1:5432/threatlens_test   # tests drop and recreate the schema
pytest
```

The tests skip if the database is unreachable. `python -m threatlens.migrate`
applies `sql/*.sql` in name order to `DATABASE_URL`, once each; add a new
file (`002_...sql`) for every schema change, never edit an applied one.
The same tests run in GitHub Actions on every push (`.github/workflows/tests.yml`).
