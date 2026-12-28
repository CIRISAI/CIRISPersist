-- v63.7.0 -- the membership records of a room, found by the room's group id.
--
-- A roster row and a membership row state the group they are of in their
-- payload alone, and nothing indexed it: finding one room's meant reading
-- every such row the store holds. One entry for each held statement of those
-- two families. `group_id` is the 32 bytes the group id names; NULL where the
-- row states none that reads, so that the row is not read again.
--
-- Written with the statement; the open fills it for the rows held before
-- (`edition2::index_reads::fill_room_rows_*`), which are few: no row of
-- `ceg_statements` is rewritten. An entry goes with its statement. Nothing is
-- decided from it: the rows found are read and judged by their readers.
CREATE TABLE cirislens.ceg_room_rows (
    statement_id BYTEA NOT NULL PRIMARY KEY
        REFERENCES cirislens.ceg_statements (statement_id) ON DELETE CASCADE,
    group_id     BYTEA
);
CREATE INDEX ceg_room_rows_group ON cirislens.ceg_room_rows (group_id, statement_id)
    WHERE group_id IS NOT NULL;
