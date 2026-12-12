-- v62.5.0 (canonical-1's CPU) — the store's GENERATION: one random token that
-- changes whenever `ceg_statements` changes, in the same transaction as the
-- change. A read that is a pure function of the held statements (the whole
-- store scan, `ask::rows::Scan`) is kept per token and shared, so every seat
-- and owner reading between two writes uses one scan instead of each reading
-- and hashing the whole store.
--
-- A token, not a counter or a sequence: a reader sees the new token exactly
-- when it sees the rows that changed (a sequence value is visible before its
-- transaction commits), and two copies of one database (a template clone)
-- share a token only while their statements are the same. Row-level triggers:
-- an `ON CONFLICT DO NOTHING` re-put of a held statement writes no row and
-- moves nothing. The one row serialises concurrent statement writers on its
-- row lock until they commit. Persist decides nothing from the token.
CREATE TABLE cirislens.ceg_generation (
    one   boolean PRIMARY KEY DEFAULT true CHECK (one),
    token bytea NOT NULL
);
INSERT INTO cirislens.ceg_generation (token) VALUES (uuid_send(gen_random_uuid()));
CREATE FUNCTION cirislens.ceg_generation_bump() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE cirislens.ceg_generation SET token = uuid_send(gen_random_uuid());
    RETURN NULL;
END
$$;
CREATE TRIGGER ceg_generation_bump
AFTER INSERT OR UPDATE OR DELETE ON cirislens.ceg_statements
FOR EACH ROW EXECUTE FUNCTION cirislens.ceg_generation_bump();
