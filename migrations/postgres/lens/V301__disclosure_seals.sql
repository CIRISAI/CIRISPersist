-- V301 — blind members are minted as disclosures and held on the bytes plane
-- (CC 2.6.1.10). CIRISPersist v62.0.3.
--
-- A disclosure of a `self` or `family` row is sealed at rest under a content
-- DEK (the key_grant cascade's at-rest grant, federation_blob_key_grants).
-- Its row commits to the digest of its PLAIN bytes; the bytes plane holds
-- the ciphertext envelope at its own address. This table is that relation:
-- which sealed blob holds the disclosure a digest names. The digest is
-- checked again after the envelope opens.
CREATE TABLE cirislens.disclosure_seals (
    digest bytea NOT NULL PRIMARY KEY,
    at_rest_sha256 bytea NOT NULL,
    row_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT disclosure_seals_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT disclosure_seals_at_rest_sha256_check CHECK ((octet_length(at_rest_sha256) = 32))
);
CREATE INDEX disclosure_seals_by_row ON cirislens.disclosure_seals (row_id);
