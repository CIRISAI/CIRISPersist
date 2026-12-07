-- v62.2.0 (Edge's file wiring; CIRISPersist#1283) — the ADDRESS a row STATES
-- for the bytes it names, so the file reads stop decoding every held statement
-- to find the rows of one digest or one stream. `address` is written at insert
-- from the already-decoded row: a `file:{version}` row's body `digest`
-- (`sha256:` and 64 hex) or `stream_id` (`file-` and 64 hex), and a
-- `trace:{form}:{version}` row's `manifest.content_hash`, and a custody
-- report's one `evidence_refs` digest (each `sha256:` and 64 hex). NULL for
-- every other row, and for a row held before this migration:
-- the reads take the NULL rows of the family as candidates and decode them,
-- so a row held before V306 is still found. Persist decides nothing from the
-- column; the reads decode each row they are handed.
ALTER TABLE cirislens.ceg_statements ADD COLUMN address text;
-- The rows of one address.
CREATE INDEX ceg_statements_address_row ON cirislens.ceg_statements (address, row_id)
    WHERE address IS NOT NULL;
-- The rows of one family, by row id: the family reads (`rows_by_family`)
-- and the NULL candidates of an address read.
CREATE INDEX ceg_statements_family_row ON cirislens.ceg_statements (family, row_id);
-- The rows of one family whose address is unknown (held before V306, or of
-- no address): the candidates an address read decodes beside the indexed hits.
CREATE INDEX ceg_statements_unaddressed ON cirislens.ceg_statements (family, row_id)
    WHERE address IS NULL;
