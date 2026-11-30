# Status page

`threatlens/web/status.html` (the **Status** tab beside the feed) shows whether the hourly
service is healthy, from `status.json` alone. Every hourly run already writes that file, so
the page needs no Neon, Cloudflare or GitHub keys and no logins.

| Check | Green | Amber | Red |
| --- | --- | --- | --- |
| Last update | written ≤ 90 min ago | ≤ 3 h | older |
| Hourly runs | ≥ 22 of 24 in the last 24 h | ≥ 18 | fewer |
| Run success | ≥ 95 % | ≥ 80 % | lower |
| Last run | `ok` | `partial` | failed |
| Sources | no failures | one failure in a row | two or more in a row |
| Free plans | every budget < 70 % | one > 70 % | one > 90 % |

A missing hourly run shows as a stale "last update" and a low run count, whether the
Cloudflare trigger or GitHub failed; the Consoles links lead to each service for detail.

## Graphs

Drawn from `status.json` → `history` (last 48 hours of runs, last 14 days), as plain SVG with
no chart library. Until the hourly run publishes `history` (PR #52, merged after gate G1)
the page shows a note in their place.

| Graph | Shows | Line |
| --- | --- | --- |
| Hourly runs, last 48 h | one bar per hour: ok, partial, failed, or a grey stub for no run | — |
| Runs per day | 14 days | 24 a day |
| New items per day | 14 days (hover: updated too) | — |
| Database size | 14 days, axis to Neon's 1 GB | 70 %: retention starts |
| Neon data out per day (estimate) | 14 days | free plan / 30 days |

## View the live service on this computer

```
mkdir -p site/live && cd site/live
gh release download site-data --repo OWNER/threatlens -p site-data.tar.gz --clobber
tar -xzf site-data.tar.gz --no-same-owner && rm site-data.tar.gz
cd ../.. && python -m threatlens.site serve --data site/live      # then open http://127.0.0.1:8000/status.html
```

For a fresh status only: `gh release download site-data --repo OWNER/threatlens -p status.json -D site/live --clobber`
and reload the page. `site/live/` is ignored by git.

## Later (after gate G1)

- Merge PR #52 (`history` in `status.json`), which switches the graphs on.
- Add the latest backup to `status.json` and a backup check.
- A "nothing ran for 3 hours" alert, so problems reach the owner without opening the page.
