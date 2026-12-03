-- v62.0.3 (CIRISPersist, person_rows constant work; CC 5.4.6) — the placement a
-- row STATES, so the person read can stop loading rows that cannot reach a
-- stranger. `placement` is the row's stated `cohort_scope` (`self`,
-- `federation`, or a cohort kind); `recipient` is the key an ADDRESSED row is
-- for (`for_key_id`, else the `sub` of an `mls:welcome`). Both are written at
-- insert from the already-decoded row. NULL `placement` means UNKNOWN (a row
-- held before this migration, or one stating no scope): a candidate, the
-- audience read still decides. Persist decides no audience from these columns;
-- they only bound which rows are LOADED for a peer that is not the person's.
ALTER TABLE cirislens.ceg_statements ADD COLUMN placement text;
ALTER TABLE cirislens.ceg_statements ADD COLUMN recipient text;
-- The two directory sides, WITHOUT the rows that state `self`: an ordered
-- index search that touches no entry of a self-placed row.
CREATE INDEX ceg_statements_author_open ON cirislens.ceg_statements (author, row_id)
    WHERE placement IS NULL OR placement <> 'self';
CREATE INDEX ceg_statements_sub_open ON cirislens.ceg_statements (sub, row_id)
    WHERE placement IS NULL OR placement <> 'self';
-- The rows addressed to one key.
CREATE INDEX ceg_statements_recipient_row ON cirislens.ceg_statements (recipient, row_id)
    WHERE recipient IS NOT NULL;
