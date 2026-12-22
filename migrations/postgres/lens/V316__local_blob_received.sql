-- v63.4.0 (CC 3.1.3.3) -- the rows a held blob's bytes were received under,
-- local to this node: one entry for each (digest, row) at each door where the
-- bytes landed. A node offers a blob for a row only where it holds the bytes
-- under some row whose audience contains that row's (the Kernel's
-- `blob::custody_for`). A blob with no entry was held before the record began
-- and is read over every held row naming it. Never replicated. An entry goes
-- with its blob.
CREATE TABLE cirislens.local_blob_received (
    sha256 BYTEA NOT NULL REFERENCES cirislens.federation_blobs (sha256) ON DELETE CASCADE,
    row_id BYTEA NOT NULL,
    PRIMARY KEY (sha256, row_id)
);
-- The rows with no address were candidates of every address read of their
-- family (V306). They are read once more at the open, and each gets its
-- address, or the word for "none", so an address read is its own answer.
UPDATE cirislens.ceg_statements SET index_v = 0 WHERE address IS NULL;
