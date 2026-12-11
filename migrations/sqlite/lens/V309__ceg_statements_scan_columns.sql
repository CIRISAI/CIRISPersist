-- v62.7.0 (CIRISPersist#1330) — the seat and audience lookups read the store's
-- own indexes, and nothing holds the whole store's index in memory. What the
-- whole-store scan (`ask::rows::Scan`) derived by decoding every held
-- statement, and no column held, is stored here:
--
--   * `identity_key_id`, `occurrence_key_id` — the payload's members of those
--     names (the key lane reads them of an occurrence row). Written at insert
--     from the already-decoded row, for every row that states them.
--   * `index_v` — 0 until the row's statement has been read for these two
--     columns and for its `attached_head_digest` (which is also written, as a
--     `ceg_row_names` row under the role `~attached_head_digest`, so "the rows
--     that name X" is one table); 1 once it has; 2 for a statement that did
--     not decode (never retried). Rows held before this migration are 0, and
--     the open fills them (`edition2::index_reads::backfill_*`) before the
--     engine serves a read, as V094 and V163 do.
--
-- Persist decides nothing from these columns: they are selectors, and each
-- read hands its rows back to the callers that decode them.
ALTER TABLE ceg_statements ADD COLUMN identity_key_id TEXT;
ALTER TABLE ceg_statements ADD COLUMN occurrence_key_id TEXT;
ALTER TABLE ceg_statements ADD COLUMN index_v INTEGER NOT NULL DEFAULT 0;
-- The occurrence rows that carry one key, by either member.
CREATE INDEX ceg_statements_identity_key ON ceg_statements (identity_key_id, row_id)
    WHERE identity_key_id IS NOT NULL;
CREATE INDEX ceg_statements_occurrence_key ON ceg_statements (occurrence_key_id, row_id)
    WHERE occurrence_key_id IS NOT NULL;
-- The rows a key signed a statement of (the signer's identity reference is
-- the base64url of `kid`).
-- The rows of one key in the few families a key lane reads, by family.
CREATE INDEX ceg_statements_sub_family_row ON ceg_statements (sub, family, row_id);
CREATE INDEX ceg_statements_kid_row ON ceg_statements (kid, row_id);
-- The statements still to be read for the columns above: empty once the open
-- has run, so the probe at each boot is one empty-index look.
CREATE INDEX ceg_statements_index_pending ON ceg_statements (statement_id)
    WHERE index_v = 0;
-- v62.7.0 (review) — the statements that did not decode (`index_v = 2`): a read
-- refuses while one is held, as the whole-store scan did, and finds it here.
CREATE INDEX ceg_statements_index_undecodable ON ceg_statements (statement_id)
    WHERE index_v = 2;
