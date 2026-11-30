-- Migration 002 (Step 5).
-- items: remember which source supplied the title and the summary, so a
-- lower-priority source cannot overwrite them (see threatlens.db.TEXT_PRIORITY).
ALTER TABLE items ADD COLUMN title_source   text;
ALTER TABLE items ADD COLUMN summary_source text;

-- source_state: HTTP validators from the last successful fetch, so a collector
-- can send If-None-Match / If-Modified-Since and skip unchanged feeds (304).
ALTER TABLE source_state ADD COLUMN http_etag          text;
ALTER TABLE source_state ADD COLUMN http_last_modified text;
