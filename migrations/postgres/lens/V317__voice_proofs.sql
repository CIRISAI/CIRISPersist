-- v63.4.0 -- what a node reads again after every start, kept.
--
-- The signed objects of one type (the trust-root bundles): no index held
-- `typ`, so this read walked every held row, and every voice proof, key
-- directory and identity-type read makes it.
CREATE INDEX ceg_statements_typ ON cirislens.ceg_statements (typ, statement_id);
-- The statements proven a voice of their issuer: the signature verifies and
-- the signing key is a key of the `iss`. Neither the bytes, nor the
-- signature, nor what proved the key is taken back, so a proof stands; it was
-- run again for every row after each start. `rules` names the rules it was
-- run under: another set of rules proves again. Local to the node, never
-- replicated. A proof goes with its statement.
CREATE TABLE cirislens.local_voice_proofs (
    statement_id BYTEA NOT NULL PRIMARY KEY
        REFERENCES cirislens.ceg_statements (statement_id) ON DELETE CASCADE,
    rules        TEXT NOT NULL
);
