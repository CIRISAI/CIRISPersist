-- v62.0.3 (CIRISPersist, the person reads) — the rows a key wrote or is the
-- subject of, in ANY family, in row-id order: `person_rows` pages them by
-- cursor. Two covering indexes, one per side, so each side is an ordered index
-- search (`author = ? AND row_id > ?`, `sub = ? AND row_id > ?`) and neither a
-- scan of the family nor a sort. A counted row's `author` is NULL and is
-- never read this way.
CREATE INDEX ceg_statements_author_row ON ceg_statements (author, row_id);
CREATE INDEX ceg_statements_sub_row ON ceg_statements (sub, row_id);
