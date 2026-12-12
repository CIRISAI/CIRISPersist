-- v62.7.0 (CIRISPersist#1330) — see the sqlite migration of the same version:
-- `identity_key_id` and `occurrence_key_id` (payload members the key lane
-- reads), `index_v` (0 until a statement has been read for them and for its
-- `attached_head_digest`, 1 once it has, 2 for a statement that did not
-- decode), the indexes the seat and audience lookups read, and the partial
-- index of statements still to be read (empty once the open has run).
ALTER TABLE cirislens.ceg_statements ADD COLUMN identity_key_id text;
ALTER TABLE cirislens.ceg_statements ADD COLUMN occurrence_key_id text;
ALTER TABLE cirislens.ceg_statements ADD COLUMN index_v integer NOT NULL DEFAULT 0;
CREATE INDEX ceg_statements_identity_key ON cirislens.ceg_statements (identity_key_id, row_id)
    WHERE identity_key_id IS NOT NULL;
CREATE INDEX ceg_statements_occurrence_key ON cirislens.ceg_statements (occurrence_key_id, row_id)
    WHERE occurrence_key_id IS NOT NULL;
-- The rows of one key in the few families a key lane reads, by family.
CREATE INDEX ceg_statements_sub_family_row ON cirislens.ceg_statements (sub, family, row_id);
CREATE INDEX ceg_statements_kid_row ON cirislens.ceg_statements (kid, row_id);
CREATE INDEX ceg_statements_index_pending ON cirislens.ceg_statements (statement_id)
    WHERE index_v = 0;
-- v62.7.0 (review) — the statements that did not decode (`index_v = 2`): a read
-- refuses while one is held, as the whole-store scan did, and finds it here.
CREATE INDEX ceg_statements_index_undecodable ON cirislens.ceg_statements (statement_id)
    WHERE index_v = 2;
