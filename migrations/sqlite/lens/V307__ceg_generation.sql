-- v62.5.0 (canonical-1's CPU) — the store's GENERATION: one random token that
-- changes whenever `ceg_statements` changes, in the same transaction as the
-- change. A read that is a pure function of the held statements (the whole
-- store scan, `ask::rows::Scan`) is kept per token and shared, so every seat
-- and owner reading between two writes uses one scan instead of each reading
-- and hashing the whole store.
--
-- A token, not a counter: two copies of one store share a token only while
-- their statements are the same, and each takes a fresh random one at its
-- next write, so a reading kept for one is never served for the other. It is
-- written by triggers, so no write path can forget it, and a reader sees the
-- new token exactly when it sees the rows that changed. An idempotent re-put
-- (`INSERT OR IGNORE` of a held statement) writes no row and moves nothing.
-- Persist decides nothing from the token.
CREATE TABLE ceg_generation (
    one   INTEGER PRIMARY KEY CHECK (one = 1),
    token BLOB NOT NULL
);
INSERT INTO ceg_generation (one, token) VALUES (1, randomblob(16));
CREATE TRIGGER ceg_generation_insert AFTER INSERT ON ceg_statements
BEGIN
    UPDATE ceg_generation SET token = randomblob(16);
END;
CREATE TRIGGER ceg_generation_update AFTER UPDATE ON ceg_statements
BEGIN
    UPDATE ceg_generation SET token = randomblob(16);
END;
CREATE TRIGGER ceg_generation_delete AFTER DELETE ON ceg_statements
BEGIN
    UPDATE ceg_generation SET token = randomblob(16);
END;
