"""FIRST EPSS (Exploit Prediction Scoring System) collector — issue #5.

Source:   https://www.first.org/epss/  (scores produced by Empirical Security
          for the FIRST EPSS SIG)
Feed:     one gzipped CSV with the score of every published CVE
          (~2.8 MB gz, ~407,000 rows in November 2026), published once a day
          at about 13:30 UTC. The "current" URL redirects to the dated file.
          First line: "#model_version:v2026.06.15,score_date:2026-11-16T12:03:16Z",
          then "cve,epss,percentile".
Terms:    free, no registration, no licence named; attribution is requested
          ("Attribution is requested when EPSS data is used in publications or
          products"), so the site credits FIRST EPSS.
Limits:   none for the file. The lookup API (api.first.org/data/v1/epss) is
          "designed for lookup, not bulk access" and is deliberately not used.

Enrichment only: EPSS never creates an item. It sets `exploit_probability`
on CVE items that the CVE Program, NVD or KEV already stored. A CVE that EPSS
scores before those sources deliver it gets its score on the next new file.

Cost control: the stored scores are read once, and only rows whose score
(rounded to the column's 4 decimals) differs are passed on to the upsert;
about 4,000 a day. A move is a visible change only when it crosses a whole
percent (db.merge). The run checks hourly; between publications the server
answers 304 and nothing else happens.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, ClassVar, Iterable

from .. import db, http
from ..model import Item, ItemType, SourceRef, item_id
from . import register
from .base import Collector

FEED_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
LOOKUP_URL = "https://api.first.org/data/v1/epss?cve={cve}"
# Never applied: a stand-in date later than any real one, so merge() keeps the stored published_at.
_NOT_A_DATE = datetime(9999, 12, 31, tzinfo=timezone.utc)


def parse_header(line: str) -> dict[str, str]:
    """'#model_version:v2026.06.15,score_date:2026-11-16T12:03:16Z' -> {'model_version': ..., 'score_date': ...}."""
    if not line.startswith("#"):
        raise ValueError(f"EPSS file has no '#model_version' header line; format changed? got {line[:80]!r}")
    fields: dict[str, str] = {}
    for part in line[1:].strip().split(","):
        key, sep, value = part.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    for key in ("model_version", "score_date"):
        if not fields.get(key):
            raise ValueError(f"EPSS header line lacks {key!r}: {line[:120]!r}")
    datetime.fromisoformat(fields["score_date"].replace("Z", "+00:00"))  # raises on a malformed date
    return fields


@register
class EpssCollector(Collector):
    name = "epss"
    interval_minutes = 60          # hourly conditional check; a new file appears once a day
    initial_lookback = None        # every file is the full list
    enrich_only = True
    batch_size = 1000
    #: A real file has ~400,000 rows; far fewer means a truncated or wrong download.
    min_rows: ClassVar[int] = 100_000

    def fetch(self, since: datetime | None) -> Iterable[dict[str, Any]]:
        resp = self.conditional_get(FEED_URL)
        if resp is None:  # 304: no new file since the last successful run
            return
        raw = http.gunzip(resp.content)  # ~16 MB; refuses a gzip bomb; checked whole before anything is written
        lines = raw.count(b"\n")
        if lines - 2 < self.min_rows:  # minus the comment and column lines; a last line may lack "\n"
            raise ValueError(f"EPSS file has only ~{max(lines - 1, 0)} rows (expected at least {self.min_rows}); truncated?")
        text = io.StringIO(raw.decode("utf-8"), newline="")
        del raw
        header = parse_header(text.readline())
        reader = csv.DictReader(text)
        if reader.fieldnames is None or not {"cve", "epss"} <= set(reader.fieldnames):
            raise ValueError(f"EPSS file columns are {reader.fieldnames}; expected cve, epss, percentile")
        self.info.update(model_version=header["model_version"], score_date=header["score_date"])

        if self.conn is None:
            raise RuntimeError("fetch() needs the database connection that run() sets")
        stored = db.stored_exploit_probabilities(self.conn)
        rows = not_stored = unchanged = 0
        for row in reader:
            rows += 1
            cve = (row.get("cve") or "").strip().upper()
            iid = f"cve:{cve}"
            if iid not in stored:
                not_stored += 1
                continue
            try:
                score = round(float(row["epss"]), 4)
            except (TypeError, ValueError):
                yield row  # let convert() raise, so the framework counts the bad record
                continue
            old = stored[iid]
            if old is not None and abs(score - old) < db.EPSS_MIN_MOVE:   # invisible move: not written, not re-published
                unchanged += 1
                continue
            yield {**row, "cve": cve, "epss": score}
        self.info.update(rows_in_file=rows, not_stored=not_stored, unchanged_score=unchanged)

    def convert(self, raw: dict[str, Any]) -> Item | None:
        cve = str(raw["cve"]).strip().upper()
        score = round(float(raw["epss"]), 4)
        return Item(
            id=item_id(cve=cve),
            type=ItemType.VULNERABILITY,      # merge() never downgrades a stored type
            title="",                         # empty text never overwrites stored text
            identifiers=[cve],
            published_at=_NOT_A_DATE,         # later than any stored date, so never applied
            exploit_probability=score,
            sources=[SourceRef(source=self.name, url=LOOKUP_URL.format(cve=cve),
                               fetched_at=datetime.now(timezone.utc))],
        )
