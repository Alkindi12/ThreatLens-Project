-- Migration 003 (Step 9).
-- source_state.cursor: per-source bookkeeping that does not fit one watermark,
-- e.g. MSRC's {"2026-Nov": {"sha256": "...", "fetched_at": "..."}} per monthly
-- document. Written only when a run succeeds, like the watermark.
ALTER TABLE source_state ADD COLUMN cursor jsonb NOT NULL DEFAULT '{}';
