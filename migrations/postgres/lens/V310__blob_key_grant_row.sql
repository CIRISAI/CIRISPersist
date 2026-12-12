-- v62.8.0 -- a stored wrap names the concluding `key_grant` row it came from.
--
-- `federation_blob_key_grants` is one slot per (at_rest_sha256, recipient_key_id)
-- and had no provenance, so a wrap that reached a slot from a row that does
-- not conclude (a grant not signed by its sealer, which an earlier release
-- projected) could not be told from the sealer's and stood between the
-- recipient and the owner's grant. `grant_row` is the hex id of the
-- concluding row the wrap came from. It is NULL for a slot written before
-- this migration, for the '__persist_self__' sentinel, and for a wrap a
-- peer served; a NULL slot is confirmed lazily, once, when it is next read
-- (a concluding row of the same wrap is looked up and stamped), never here.
-- Nothing is rewritten.
ALTER TABLE cirislens.federation_blob_key_grants ADD COLUMN grant_row TEXT;

-- The content-grant signer leg reads who sealed the blob a grant is of by the
-- grant's `at_rest_sha256` (CC 4.4.3.16): one indexed read, not a scan.
CREATE INDEX disclosure_seals_by_address ON cirislens.disclosure_seals (at_rest_sha256);
