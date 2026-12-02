-- V301 — blind members are minted as disclosures and held on the bytes plane
-- (CC 2.6.1.10). CIRISPersist v62.0.3.
--
-- A disclosure of a `self` or `family` row is sealed at rest under a content
-- DEK (the key_grant cascade's at-rest grant, federation_blob_key_grants).
-- Its row commits to the digest of its PLAIN bytes; the bytes plane holds
-- the ciphertext envelope at its own address. This table is that relation:
-- which sealed blob holds the disclosure a digest names. The digest is
-- checked again after the envelope opens.
CREATE TABLE disclosure_seals (
    -- SHA-256 of the disclosure's plain bytes (the digest its row carries).
    digest          BLOB NOT NULL PRIMARY KEY
        CHECK (length(digest) = 32),
    -- SHA-256 of the sealed envelope (the federation_blobs address).
    at_rest_sha256  BLOB NOT NULL
        CHECK (length(at_rest_sha256) = 32),
    -- The row id (lowercase hex) whose payload commits to the digest.
    row_id          TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f', 'now'))
);
CREATE INDEX disclosure_seals_by_row ON disclosure_seals (row_id);
