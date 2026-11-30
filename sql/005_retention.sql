-- Migration 005 (Step 17, issue #24): database retention.
--
-- retired_items: ids removed from `items` by threatlens.retention after their month
-- file was published. Their full copy lives in months/YYYY-MM.json (the archive).
-- A collector that sees a retired id again ignores it (a score or record update for an
-- old item would otherwise re-create a thin copy that overwrites the archived one),
-- unless the item is now exploited: then it comes back, and the export merges it with
-- its archived copy. The id stays listed (the collector login cannot delete); only ids
-- missing from `items` are checked, so a listed id that is stored again is a revived one. About 50-70 bytes per id with its index (~6 MB per 100,000 ids).
CREATE TABLE retired_items (
  id         text PRIMARY KEY,
  retired_on date NOT NULL DEFAULT current_date
);

-- retention_log: one row per clean-up, so the weekly schedule and the size check
-- know what happened last, and the numbers can be measured (#17).
CREATE TABLE retention_log (
  id              bigserial PRIMARY KEY,
  ran_at          timestamptz NOT NULL DEFAULT now(),
  reason          text NOT NULL,             -- 'weekly', 'size', 'manual'
  window_days     integer NOT NULL,          -- the publication window kept
  deleted         integer NOT NULL DEFAULT 0,
  db_bytes_before bigint,
  used_bytes_after bigint,                   -- estimate: file size minus space freed for reuse
  notes           jsonb NOT NULL DEFAULT '{}'
);
