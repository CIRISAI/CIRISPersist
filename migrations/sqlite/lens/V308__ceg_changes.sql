-- v62.5.1 (canonical-1's CPU) — WHICH rows changed, beside V307's "something
-- changed". Server measured the seat's cost per arriving node as linear in
-- the store: every store change rebuilt the whole scan (every held statement
-- read, decoded and hashed). With the rows of each change named, a kept
-- reading is advanced by re-reading those rows alone (CC 2.7.10: "A node MAY
-- keep its folded state and fold only the rows it has not yet folded").
--
-- `ceg_generation.seq` counts changes; `ceg_changes` keeps, for each of the
-- last 4,096, the token the change set and the row id it touched. A reader
-- that holds a reading at (token, seq) asks for the changes after it. The
-- answer is used only if the log still holds the entry at that seq AND its
-- token is the reader's: a copy of the store that diverged has another token
-- there, and a reader too far behind finds no entry; both rebuild. Written
-- by the same triggers as the token, in the change's own transaction.
ALTER TABLE ceg_generation ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
CREATE TABLE ceg_changes (
    seq    INTEGER PRIMARY KEY,
    token  BLOB NOT NULL,
    row_id BLOB NOT NULL
);
DROP TRIGGER ceg_generation_insert;
DROP TRIGGER ceg_generation_update;
DROP TRIGGER ceg_generation_delete;
CREATE TRIGGER ceg_generation_insert AFTER INSERT ON ceg_statements
BEGIN
    UPDATE ceg_generation SET token = randomblob(16), seq = seq + 1;
    INSERT INTO ceg_changes (seq, token, row_id)
        SELECT seq, token, NEW.row_id FROM ceg_generation;
    DELETE FROM ceg_changes WHERE seq <= (SELECT seq FROM ceg_generation) - 4096;
END;
CREATE TRIGGER ceg_generation_update AFTER UPDATE ON ceg_statements
BEGIN
    UPDATE ceg_generation SET token = randomblob(16), seq = seq + 1;
    INSERT INTO ceg_changes (seq, token, row_id)
        SELECT seq, token, NEW.row_id FROM ceg_generation;
    DELETE FROM ceg_changes WHERE seq <= (SELECT seq FROM ceg_generation) - 4096;
END;
CREATE TRIGGER ceg_generation_delete AFTER DELETE ON ceg_statements
BEGIN
    UPDATE ceg_generation SET token = randomblob(16), seq = seq + 1;
    INSERT INTO ceg_changes (seq, token, row_id)
        SELECT seq, token, OLD.row_id FROM ceg_generation;
    DELETE FROM ceg_changes WHERE seq <= (SELECT seq FROM ceg_generation) - 4096;
END;
