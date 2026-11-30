-- Migration 004 (Step 13).
-- items.updated_at: when the row was last written, by any write, including the
-- silent ones (a daily EPSS move, a refreshed fetch time). last_changed_at only
-- moves on visible changes. The exporter reads "everything written since the
-- last publish" by this column, so a publish never re-reads the whole table
-- (Neon Free allows 5 GB of data out per month).
ALTER TABLE items ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX items_updated_at_idx ON items (updated_at);
