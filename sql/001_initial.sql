-- ThreatLens schema, migration 001.
-- Applied by `python -m threatlens.migrate`; files in sql/ run in name order once each.

CREATE TYPE item_type AS ENUM (
  'vulnerability', 'exploited_vulnerability', 'patch', 'attack', 'breach', 'news'
);
CREATE TYPE severity_label AS ENUM ('critical', 'high', 'medium', 'low', 'unrated');
-- 'estimated' is reserved for the Stage 3 model; Stage 1 writes only vendor and nvd.
CREATE TYPE severity_origin AS ENUM ('vendor', 'nvd', 'estimated');

-- One row per item in the common format (proposal section 6).
CREATE TABLE items (
  id                  text PRIMARY KEY,              -- deterministic, see threatlens.model.item_id
  type                item_type NOT NULL,
  title               text NOT NULL,
  summary             text NOT NULL DEFAULT '',      -- news: headline excerpt only, never the article
  identifiers         text[] NOT NULL DEFAULT '{}',  -- CVE IDs, advisory IDs
  published_at        timestamptz NOT NULL,          -- from the source
  source_updated_at   timestamptz,                   -- from the source
  first_seen_at       timestamptz NOT NULL DEFAULT now(),
  last_changed_at     timestamptz NOT NULL DEFAULT now(),  -- moves only when a field really changed
  change_note         text,                          -- what changed last, e.g. 'added to CISA KEV'
  severity_label      severity_label NOT NULL DEFAULT 'unrated',
  severity_score      numeric(3,1),                  -- CVSS 0.0-10.0 when one exists
  severity_origin     severity_origin,
  exploited           boolean NOT NULL DEFAULT false,
  exploited_since     date,                          -- CISA KEV dateAdded
  exploit_probability numeric(5,4),                  -- EPSS, 0-1
  products            text[] NOT NULL DEFAULT '{}',
  vendors             text[] NOT NULL DEFAULT '{}',
  platforms           text[] NOT NULL DEFAULT '{}',
  categories          text[] NOT NULL DEFAULT '{}',
  countries           text[] NOT NULL DEFAULT '{}',
  sectors             text[] NOT NULL DEFAULT '{}',
  sources             jsonb NOT NULL DEFAULT '[]',   -- [{"source": "...", "url": "...", "fetched_at": "..."}]
  extra               jsonb NOT NULL DEFAULT '{}',   -- per-source details without a column (KEV due date, CWE, ...)
  CONSTRAINT items_severity_score_range CHECK (severity_score IS NULL OR (severity_score >= 0 AND severity_score <= 10)),
  CONSTRAINT items_exploit_probability_range CHECK (exploit_probability IS NULL OR (exploit_probability >= 0 AND exploit_probability <= 1))
);

CREATE INDEX items_published_at_idx   ON items (published_at DESC);
CREATE INDEX items_last_changed_at_idx ON items (last_changed_at DESC);
CREATE INDEX items_type_idx           ON items (type);
CREATE INDEX items_exploited_idx      ON items (exploited) WHERE exploited;
CREATE INDEX items_identifiers_gin    ON items USING gin (identifiers);
CREATE INDEX items_vendors_gin        ON items USING gin (vendors);
CREATE INDEX items_platforms_gin      ON items USING gin (platforms);
CREATE INDEX items_categories_gin     ON items USING gin (categories);

-- One row per collector: where it got to and how it is doing.
CREATE TABLE source_state (
  source               text PRIMARY KEY,
  watermark            timestamptz,                  -- "give me everything since" value for the next fetch
  interval_minutes     integer NOT NULL DEFAULT 30,  -- a run skips a source that is not yet due
  last_run_at          timestamptz,
  last_success_at      timestamptz,
  last_error           text,
  consecutive_failures integer NOT NULL DEFAULT 0
);

-- One row per workflow run, for status.json and the Stage 1 measurements.
CREATE TABLE runs (
  id           bigserial PRIMARY KEY,
  started_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  result       text,                                 -- 'ok', 'partial', 'failed'
  sources_run  text[] NOT NULL DEFAULT '{}',
  added        integer NOT NULL DEFAULT 0,
  updated      integer NOT NULL DEFAULT 0,
  duration_s   numeric(8,2),
  db_bytes     bigint,
  notes        jsonb NOT NULL DEFAULT '{}'           -- per-source counts and errors
);
