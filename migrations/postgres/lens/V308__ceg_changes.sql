-- v62.5.1 (canonical-1's CPU) — WHICH rows changed, beside V307's "something
-- changed". With the rows of each change named, a kept reading is advanced
-- by re-reading those rows alone (CC 2.7.10: "A node MAY keep its folded
-- state and fold only the rows it has not yet folded").
--
-- `ceg_generation.seq` counts changes; `ceg_changes` keeps, for each of the
-- last 4,096, the token the change set and the row id it touched. A reader
-- that holds a reading at (token, seq) asks for the changes after it. The
-- answer is used only if the log still holds the entry at that seq AND its
-- token is the reader's: a clone of the database that diverged has another
-- token there, and a reader too far behind finds no entry; both rebuild.
-- Written by V307's trigger, in the change's own transaction; the writers
-- already serialise on the one generation row, so `seq` follows commit order.
ALTER TABLE cirislens.ceg_generation ADD COLUMN seq bigint NOT NULL DEFAULT 0;
CREATE TABLE cirislens.ceg_changes (
    seq    bigint PRIMARY KEY,
    token  bytea NOT NULL,
    row_id bytea NOT NULL
);
CREATE OR REPLACE FUNCTION cirislens.ceg_generation_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    s bigint;
    t bytea;
    r bytea;
BEGIN
    IF TG_OP = 'DELETE' THEN
        r := OLD.row_id;
    ELSE
        r := NEW.row_id;
    END IF;
    UPDATE cirislens.ceg_generation
        SET token = uuid_send(gen_random_uuid()), seq = seq + 1
        RETURNING seq, token INTO s, t;
    INSERT INTO cirislens.ceg_changes (seq, token, row_id) VALUES (s, t, r);
    DELETE FROM cirislens.ceg_changes WHERE seq <= s - 4096;
    RETURN NULL;
END
$$;
