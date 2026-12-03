-- Migration 008 (1.2): one row per AI model call, for the admin page's usage table.
--
-- Written by the collector login after an explain run (and by the weekly email's AI step).
-- Counts and labels only: which provider and model, what for (job), how it ended (outcome:
-- ok, 429, 404, 503, timeout, error), tokens, seconds, and what the provider says is left today
-- (Groq sends it, Gemini does not). No prompt, no answer, no error text, never a key.
-- Rows older than 60 days are deleted by the writer (threatlens.explain.store_usage).
CREATE TABLE ai_calls (
  id                 bigserial PRIMARY KEY,
  at                 timestamptz NOT NULL DEFAULT now(),
  provider           text NOT NULL,
  model              text NOT NULL,
  job                text NOT NULL,
  outcome            text NOT NULL,
  items              integer NOT NULL DEFAULT 1,
  rejected           integer NOT NULL DEFAULT 0,
  input_tokens       integer,
  output_tokens      integer,
  seconds            real,
  remaining_requests integer,
  remaining_tokens   integer
);
CREATE INDEX ai_calls_at ON ai_calls (at);

-- Grants here too (see 007): the update workflow applies migrations itself, and the nightly
-- backup (pg_dump as the reader login) fails on a table it cannot read.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatlens_collector') THEN
    GRANT SELECT, INSERT, DELETE ON ai_calls TO threatlens_collector;
    GRANT USAGE, SELECT ON SEQUENCE ai_calls_id_seq TO threatlens_collector;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatlens_reader') THEN
    GRANT SELECT ON ai_calls TO threatlens_reader;
    GRANT SELECT ON SEQUENCE ai_calls_id_seq TO threatlens_reader;
  END IF;
END
$$;
