-- Migration 007 (Stage 4): one AI-written plain-language explanation per item.
--
-- Written by the collector login after a run (python -m threatlens.explain), read by publish.
-- The body is the validated JSON (four parts in English, the same four in Arabic, the model's
-- own category list for the cross-check). Source links are NOT stored here: the page shows the
-- item's own stored sources, so the model can never add a link.
-- source_hash = hash of the text the model was given; a changed advisory gets a new explanation.
-- ON DELETE CASCADE: when retention removes an item its explanation goes with it.
CREATE TABLE explanations (
  item_id        text PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
  created_at     timestamptz NOT NULL DEFAULT now(),
  model          text NOT NULL,
  prompt_version smallint NOT NULL,
  source_hash    text NOT NULL,
  body           jsonb NOT NULL,
  input_tokens   integer,
  output_tokens  integer
);
CREATE INDEX explanations_created_at ON explanations (created_at);

-- Grants here too, not only in `roles setup`: the nightly backup runs pg_dump as the reader
-- login, and pg_dump fails on a table it cannot read. The update workflow applies this
-- migration on its own, so the grants must arrive in the same step. Skipped where the
-- logins do not exist yet (a fresh database; `roles setup` grants them later).
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatlens_collector') THEN
    GRANT SELECT, INSERT, UPDATE ON explanations TO threatlens_collector;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatlens_reader') THEN
    GRANT SELECT ON explanations TO threatlens_reader;
  END IF;
END
$$;
